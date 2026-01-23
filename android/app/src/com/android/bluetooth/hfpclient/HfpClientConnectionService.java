/*
 * Copyright (C) 2016 The Android Open Source Project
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

package com.android.bluetooth.hfpclient;

import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothManager;
import android.content.ComponentName;
import android.net.Uri;
import android.os.ParcelUuid;
import android.telecom.Connection;
import android.telecom.ConnectionRequest;
import android.telecom.ConnectionService;
import android.telecom.PhoneAccount;
import android.telecom.PhoneAccountHandle;
import android.telecom.TelecomManager;
import android.util.Log;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Objects;

public class HfpClientConnectionService extends ConnectionService {
    private static final String TAG = HfpClientConnectionService.class.getSimpleName();

    public static final String URI_SCHEME = "bt_calling";

    private TelecomManager mTelecomManager;

    private final HeadsetClientServiceInterface mServiceInterface =
            new HeadsetClientServiceInterface();

    private final Map<BluetoothDevice, HfpClientDeviceBlock> mDeviceBlocks = new HashMap<>();

    // -------------------------------------------------------------------------------------------//
    // SINGLETON MANAGEMENT                                                                       //
    // -------------------------------------------------------------------------------------------//

    private static final Object INSTANCE_LOCK = new Object();
    private static HfpClientConnectionService sHfpClientConnectionService;

    private static void setInstance(HfpClientConnectionService instance) {
        synchronized (INSTANCE_LOCK) {
            sHfpClientConnectionService = instance;
        }
    }

    private static HfpClientConnectionService getInstance() {
        synchronized (INSTANCE_LOCK) {
            return sHfpClientConnectionService;
        }
    }

    // -------------------------------------------------------------------------------------------//
    // SERVICE LIFECYCLE                                                                          //
    // -------------------------------------------------------------------------------------------//

    @Override
    public void onCreate() {
        Log.d(TAG, "onCreate");
        mTelecomManager = getSystemService(TelecomManager.class);
        if (mTelecomManager != null) mTelecomManager.clearPhoneAccounts();

        List<BluetoothDevice> devices = mServiceInterface.getConnectedDevices();
        if (devices != null) {
            for (BluetoothDevice device : devices) {
                createBlockForDevice(device);
            }
        }

        setInstance(this);
    }

    @Override
    public void onDestroy() {
        Log.d(TAG, "onDestroy called");

        // Unregister the phone account. This should ideally happen when disconnection ensues but in
        // case the service crashes we may need to force clean.
        disconnectAll();

        setInstance(null);
    }

    // -------------------------------------------------------------------------------------------//
    // MESSAGES FROM HEADSET CLIENT SERVICE                                                       //
    // -------------------------------------------------------------------------------------------//

    /** Send a device connection state changed event to this service */
    public static void onConnectionStateChanged(
            BluetoothDevice device, int newState, int oldState) {
        HfpClientConnectionService service = getInstance();
        if (service == null) {
            Log.e(TAG, "onConnectionStateChanged: HFP Client Connection Service not started");
            return;
        }

        Log.d(
                TAG,
                "onConnectionStateChanged("
                        + ("device=" + device)
                        + (", oldState=" + oldState)
                        + (", newState=" + device)
                        + ")");

        if (newState == STATE_CONNECTED) {
            service.createBlockForDevice(device);
        } else if (newState == STATE_DISCONNECTED) {
            service.cleanupBlockForDevice(device);
        }
    }

    /** Send a device call state changed event to this service */
    public static void onCallChanged(BluetoothDevice device, HfpClientCall call) {
        HfpClientConnectionService service = getInstance();
        if (service == null) {
            Log.e(TAG, "onCallChanged: HFP Client Connection Service not started");
            return;
        }

        Log.d(
                TAG,
                "onCallChanged("
                        + ("device=" + device)
                        + (", call=" + call)
                        + ")");

        HfpClientDeviceBlock block = service.findBlockForDevice(device);
        if (block == null) {
            Log.w(TAG, "Call changed but no block for device=" + device);
            return;
        }

        // If we are not connected, then when we actually do get connected the calls should be added
        // (see ACTION_CONNECTION_STATE_CHANGED intent above).
        block.handleCall(call);
    }

    /** Send a device audio state changed event to this service */
    public static void onAudioStateChanged(BluetoothDevice device, int newState, int oldState) {
        HfpClientConnectionService service = getInstance();
        if (service == null) {
            Log.e(TAG, "onAudioStateChanged: HFP Client Connection Service not started");
            return;
        }

        Log.d(
                TAG,
                "onAudioStateChanged("
                        + ("device=" + device)
                        + (", oldState=" + oldState)
                        + (", newState=" + newState)
                        + ")");

        HfpClientDeviceBlock block = service.findBlockForDevice(device);
        if (block == null) {
            Log.w(TAG, "Device audio state changed but no block for device=" + device);
            return;
        }
        block.onAudioStateChange(newState, oldState);
    }

    // -------------------------------------------------------------------------------------------//
    // TELECOM CONNECTION SERVICE FUNCTIONS                                                       //
    // -------------------------------------------------------------------------------------------//

    // This method is called whenever there is a new incoming call (or right after BT connection).
    @Override
    public Connection onCreateIncomingConnection(
            PhoneAccountHandle connectionManagerAccount, ConnectionRequest request) {
        Log.d(TAG, "onCreateIncomingConnection " + connectionManagerAccount + " req: " + request);

        HfpClientDeviceBlock block = findBlockForHandle(connectionManagerAccount);
        if (block == null) {
            Log.w(TAG, "HfpClient does not support having a connection manager");
            return null;
        }

        // We should already have a connection by this time.
        ParcelUuid callUuid =
                request.getExtras().getParcelable(TelecomManager.EXTRA_INCOMING_CALL_EXTRAS);
        HfpClientConnection connection =
                block.onCreateIncomingConnection((callUuid != null ? callUuid.getUuid() : null));
        return connection;
    }

    // This method is called *only if* Dialer UI is used to place an outgoing call.
    @Override
    public Connection onCreateOutgoingConnection(
            PhoneAccountHandle connectionManagerAccount, ConnectionRequest request) {
        Log.d(TAG, "onCreateOutgoingConnection " + connectionManagerAccount);
        HfpClientDeviceBlock block = findBlockForHandle(connectionManagerAccount);
        if (block == null) {
            Log.w(TAG, "HfpClient does not support having a connection manager");
            return null;
        }
        HfpClientConnection connection = block.onCreateOutgoingConnection(request.getAddress());
        return connection;
    }

    // This method is called when:
    // 1. Outgoing call created from the AG.
    // 2. Call transfer from AG -> HF (on connection when existed call present).
    @Override
    public Connection onCreateUnknownConnection(
            PhoneAccountHandle connectionManagerAccount, ConnectionRequest request) {
        Log.d(TAG, "onCreateUnknownConnection " + connectionManagerAccount);
        HfpClientDeviceBlock block = findBlockForHandle(connectionManagerAccount);
        if (block == null) {
            Log.w(TAG, "HfpClient does not support having a connection manager");
            return null;
        }

        // We should already have a connection by this time.
        ParcelUuid callUuid =
                request.getExtras().getParcelable(TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS);
        HfpClientConnection connection =
                block.onCreateUnknownConnection((callUuid != null ? callUuid.getUuid() : null));
        return connection;
    }

    @Override
    public void onConference(Connection connection1, Connection connection2) {
        Log.d(TAG, "onConference " + connection1 + " " + connection2);

        BluetoothDevice bd1 = ((HfpClientConnection) connection1).getDevice();
        BluetoothDevice bd2 = ((HfpClientConnection) connection2).getDevice();
        // We can only conference two connections on same device
        if (!Objects.equals(bd1, bd2)) {
            Log.e(
                    TAG,
                    "Cannot conference calls from two different devices "
                            + "bd1 "
                            + bd1
                            + " bd2 "
                            + bd2
                            + " conn1 "
                            + connection1
                            + "connection2 "
                            + connection2);
            return;
        }

        HfpClientDeviceBlock block = findBlockForDevice(bd1);
        if (block == null) {
            Log.w(TAG, "Conference changed but no block for device=" + bd1);
            return;
        }
        block.onConference(connection1, connection2);
    }

    // -------------------------------------------------------------------------------------------//
    // DEVICE MANAGEMENT                                                                          //
    // -------------------------------------------------------------------------------------------//

    PhoneAccount createAccount(BluetoothDevice device) {
        Uri addr = Uri.fromParts(HfpClientConnectionService.URI_SCHEME, device.getAddress(), null);
        PhoneAccountHandle handle =
                new PhoneAccountHandle(
                        new ComponentName(this, HfpClientConnectionService.class),
                        device.getAddress());

        int capabilities =
                PhoneAccount.CAPABILITY_CALL_PROVIDER
                        | PhoneAccount.CAPABILITY_PLACE_EMERGENCY_CALLS;

        PhoneAccount account =
                new PhoneAccount.Builder(handle, "HFP " + device.toString())
                        .setAddress(addr)
                        .setSupportedUriSchemes(Arrays.asList(PhoneAccount.SCHEME_TEL))
                        .setCapabilities(capabilities)
                        .build();
        Log.d(TAG, "PhoneAccount: " + account);
        return account;
    }

    private BluetoothDevice getDevice(PhoneAccountHandle handle) {
        PhoneAccount account = mTelecomManager.getPhoneAccount(handle);
        if (account == null) {
            return null;
        }
        String btAddr = account.getAddress().getSchemeSpecificPart();
        BluetoothAdapter adapter = getSystemService(BluetoothManager.class).getAdapter();
        return adapter.getRemoteDevice(btAddr);
    }

    private Map<BluetoothDevice, HfpClientDeviceBlock> getDeviceBlocks() {
        return mDeviceBlocks;
    }

    synchronized HfpClientDeviceBlock findBlockForDevice(BluetoothDevice device) {
        Log.d(TAG, "Finding block for device " + device + " blocks " + mDeviceBlocks);
        return mDeviceBlocks.get(device);
    }

    synchronized HfpClientDeviceBlock findBlockForHandle(PhoneAccountHandle handle) {
        BluetoothDevice device = getDevice(handle);
        Log.d(TAG, "Finding block for handle " + handle + " device " + device);
        return mDeviceBlocks.get(device);
    }

    synchronized HfpClientDeviceBlock createBlockForDevice(BluetoothDevice device) {
        Log.d(TAG, "Creating block for device " + device);
        if (mDeviceBlocks.containsKey(device)) {
            Log.e(TAG, "Device already exists " + device + " blocks " + mDeviceBlocks);
            return null;
        }

        HfpClientDeviceBlock block = new HfpClientDeviceBlock(device, this, mServiceInterface);
        mDeviceBlocks.put(device, block);
        return block;
    }

    synchronized void cleanupBlockForDevice(BluetoothDevice device) {
        Log.d(TAG, "cleanupBlockForDevice(device=" + device + ")");

        HfpClientDeviceBlock block = mDeviceBlocks.remove(device);
        if (block == null) {
            Log.d(TAG, "cleanupBlockForDevice(device=" + device + "): No block for device");
            return;
        }

        block.cleanup();
    }

    private synchronized void disconnectAll() {
        for (Iterator<Map.Entry<BluetoothDevice, HfpClientDeviceBlock>> it =
                        mDeviceBlocks.entrySet().iterator();
                it.hasNext(); ) {
            it.next().getValue().cleanup();
            it.remove();
        }
    }

    // -------------------------------------------------------------------------------------------//
    // UTILITIES AND DEBUG                                                                        //
    // -------------------------------------------------------------------------------------------//

    /** Dump the state of the HfpClientConnectionService and internal objects */
    public static void dump(StringBuilder sb) {
        HfpClientConnectionService instance = getInstance();
        sb.append("  HfpClientConnectionService:\n");

        if (instance == null) {
            sb.append("    null");
        } else {
            sb.append("    Devices:\n");
            for (HfpClientDeviceBlock block : instance.getDeviceBlocks().values()) {
                sb.append("      ").append(block.toString()).append("\n");
            }
        }
    }
}
