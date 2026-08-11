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

package com.android.bluetooth.call_audio.sink;

import static android.bluetooth.BluetoothProfile.STATE_CONNECTED;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;

import android.annotation.NonNull;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothManager;
import android.content.ComponentName;
import android.net.Uri;
import android.os.Handler;
import android.os.ParcelUuid;
import android.telecom.Connection;
import android.telecom.ConnectionRequest;
import android.telecom.ConnectionService;
import android.telecom.DisconnectCause;
import android.telecom.PhoneAccount;
import android.telecom.PhoneAccountHandle;
import android.telecom.TelecomManager;
import android.util.Log;

import com.android.bluetooth.btservice.AdapterService;
import com.android.bluetooth.flags.Flags;
import com.android.bluetooth.hfpclient.HeadsetClientService;

import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.function.Function;

public class BluetoothCallingConnectionService extends ConnectionService {
    private static final String TAG = BluetoothCallingConnectionService.class.getSimpleName();

    public static final String URI_SCHEME = "bt_calling";
    private static final int TELECOM_CONNECTION_ASSOCIATION_SETTLE_TIME_MS = 150;

    private TelecomManager mTelecomManager;
    private Handler mHandler = new Handler();

    private final Map<BluetoothDevice, BluetoothCallingDevice> mDevices = new ConcurrentHashMap<>();

    // -------------------------------------------------------------------------------------------//
    // SINGLETON MANAGEMENT                                                                       //
    // -------------------------------------------------------------------------------------------//

    private static final Object INSTANCE_LOCK = new Object();
    private static BluetoothCallingConnectionService sBluetoothCallingConnectionService;

    private static void setInstance(BluetoothCallingConnectionService instance) {
        synchronized (INSTANCE_LOCK) {
            sBluetoothCallingConnectionService = instance;
        }
    }

    private static BluetoothCallingConnectionService getInstance() {
        synchronized (INSTANCE_LOCK) {
            return sBluetoothCallingConnectionService;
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

        List<BluetoothDevice> devices = getConnectedDevices();
        for (BluetoothDevice device : devices) {
            createCallingDevice(device);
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
    // Calling Functions                                                                          //
    // -------------------------------------------------------------------------------------------//

    // TODO(Flags.callAudioServer): Remove this on flag cleanup
    private static <T> T withHeadsetClient(
            Function<HeadsetClientService, T> action, T defaultValue) {
        var headsetClient =
                Optional.ofNullable(AdapterService.deprecatedGetAdapterService())
                        .flatMap(
                                adapterService ->
                                        adapterService.getProfileManager().getHeadsetClient())
                        .orElse(null);
        if (headsetClient == null) {
            Log.w(TAG, "HeadsetClientService is not available");
            return defaultValue;
        }
        return action.apply(headsetClient);
    }

    private static <T> T withCallAudioServer(Function<CallAudioServer, T> action, T defaultValue) {
        var server = CallAudioServer.getInstance();
        if (server == null) {
            Log.w(TAG, "CallAudioServer is not available");
            return defaultValue;
        }
        return action.apply(server);
    }

    private static void withCallAudioServer(Consumer<CallAudioServer> action) {
        var server = CallAudioServer.getInstance();
        if (server == null) {
            Log.w(TAG, "CallAudioServer is not available");
            return;
        }
        action.accept(server);
    }

    List<BluetoothDevice> getConnectedDevices() {
        if (Flags.callAudioServer()) {
            return withCallAudioServer(s -> s.getConnectedDevices(), Collections.emptyList());
        }
        return withHeadsetClient(hC -> hC.getConnectedDevices(), Collections.emptyList());
    }

    List<DirectCall> getCurrentCalls(BluetoothDevice device) {
        if (Flags.callAudioServer()) {
            return withCallAudioServer(
                    s -> Collections.unmodifiableList(s.getCalls(device)), Collections.emptyList());
        }
        return withHeadsetClient(
                hC -> Collections.unmodifiableList(hC.getCurrentCalls(device)),
                Collections.emptyList());
    }

    List<ConferenceCall> getCurrentConferenceCalls(BluetoothDevice device) {
        if (Flags.callAudioServer()) {
            return withCallAudioServer(
                    s -> Collections.unmodifiableList(s.getConferenceCalls(device)),
                    Collections.emptyList());
        }
        return withHeadsetClient(
                hC -> Collections.unmodifiableList(hC.getCurrentConferenceCalls(device)),
                Collections.emptyList());
    }

    DirectCall dial(BluetoothDevice device, String number) {
        if (Flags.callAudioServer()) {
            return withCallAudioServer(s -> s.dial(device, number), null);
        }
        return withHeadsetClient(hC -> hC.dial(device, number), null);
    }

    boolean conference(BluetoothDevice device, Call call1, Call call2) {
        if (Flags.callAudioServer()) {
            withCallAudioServer(s -> s.conference(device, call1, call2));
            return true;
        }
        var uuid1 = call1 != null ? call1.getUuid() : null;
        var uuid2 = call2 != null ? call2.getUuid() : null;
        return withHeadsetClient(hC -> hC.conference(device, uuid1, uuid2), false);
    }

    // -------------------------------------------------------------------------------------------//
    // MESSAGES FROM HEADSET CLIENT SERVICE / CALL AUDIO SERVER (Based on Flags.callAudioServer)  //
    // -------------------------------------------------------------------------------------------//

    /** Send a device connection state changed event to this service */
    public static void onConnectionStateChanged(
            BluetoothDevice device, int newState, int oldState) {
        BluetoothCallingConnectionService service = getInstance();
        if (service == null) {
            Log.w(
                    TAG,
                    "onConnectionStateChanged("
                            + ("device=" + device)
                            + (", oldState=" + oldState)
                            + (", newState=" + newState)
                            + "): Service not available");
            return;
        }

        Log.d(
                TAG,
                "onConnectionStateChanged("
                        + ("device=" + device)
                        + (", oldState=" + oldState)
                        + (", newState=" + newState)
                        + ")");

        if (newState == STATE_CONNECTED) {
            service.createCallingDevice(device);
        } else if (newState == STATE_DISCONNECTED) {
            service.removeCallingDevice(device);
        }
    }

    /** Send a device call added event to this service */
    public static void onCallAdded(BluetoothDevice device, DirectCall call) {
        BluetoothCallingConnectionService service = getInstance();
        if (service == null) {
            Log.w(
                    TAG,
                    ("onCallAdded(device=" + device + ", call=" + call + "): ")
                            + "Service not available");
            return;
        }

        BluetoothCallingDevice callingDevice = service.getCallingDevice(device);
        if (callingDevice == null) {
            Log.w(
                    TAG,
                    ("onCallAdded(device=" + device + ", call=" + call + "): ")
                            + "Device doesn't exist");
            return;
        }

        if (call == null) {
            Log.w(TAG, "onCallAdded(device=" + device + ", call=" + call + "): Call is null");
            return;
        }

        Log.d(TAG, "onCallAdded(device=" + device + ", call=" + call + ")");

        callingDevice.onCallAdded(call);
    }

    /** Send a device call removed event to this service */
    public static void onCallRemoved(BluetoothDevice device, DirectCall call) {
        BluetoothCallingConnectionService service = getInstance();
        if (service == null) {
            Log.w(
                    TAG,
                    ("onCallRemoved(device=" + device + ", call=" + call + "): ")
                            + "Service not available");
            return;
        }

        BluetoothCallingDevice callingDevice = service.getCallingDevice(device);
        if (callingDevice == null) {
            Log.w(
                    TAG,
                    ("onCallRemoved(device=" + device + ", call=" + call + "): ")
                            + "Device doesn't exist");
            return;
        }

        if (call == null) {
            Log.w(TAG, "onCallRemoved(device=" + device + ", call=" + call + "): Call is null");
            return;
        }

        Log.d(TAG, "onCallRemoved(device=" + device + ", call=" + call + ")");

        callingDevice.onCallRemoved(call);
    }

    /** Send a device call state changed event to this service */
    public static void onCallChanged(BluetoothDevice device, DirectCall call) {
        BluetoothCallingConnectionService service = getInstance();
        if (service == null) {
            Log.w(
                    TAG,
                    ("onCallChanged(device=" + device + ", call=" + call + "): ")
                            + "Service not available");
            return;
        }

        BluetoothCallingDevice callingDevice = service.getCallingDevice(device);
        if (callingDevice == null) {
            Log.w(
                    TAG,
                    ("onCallChanged(device=" + device + ", call=" + call + "): ")
                            + "Device doesn't exist");
            return;
        }

        if (call == null) {
            Log.w(TAG, "onCallChanged(device=" + device + ", call=" + call + "): Call is null");
            return;
        }

        Log.d(TAG, "onCallChanged(device=" + device + ", call=" + call + ")");

        callingDevice.onCallChanged(call);
    }

    /** Send a device conference call added event to this service */
    public static void onConferenceCallAdded(BluetoothDevice device, ConferenceCall call) {
        BluetoothCallingConnectionService service = getInstance();
        if (service == null) {
            Log.w(
                    TAG,
                    ("onConferenceCallAdded(device=" + device + ", conference=" + call + "): ")
                            + "Service not available");
            return;
        }

        BluetoothCallingDevice callingDevice = service.getCallingDevice(device);
        if (callingDevice == null) {
            Log.w(
                    TAG,
                    ("onConferenceCallAdded(device=" + device + ", conference=" + call + "): ")
                            + "Device doesn't exist");
            return;
        }

        Log.d(TAG, "onConferenceCallAdded(device=" + device + ", conference=" + call + ")");

        callingDevice.onConferenceCallAdded(call);
    }

    /** Send a device conference call removed event to this service */
    public static void onConferenceCallRemoved(BluetoothDevice device, ConferenceCall call) {
        BluetoothCallingConnectionService service = getInstance();
        if (service == null) {
            Log.w(
                    TAG,
                    ("onConferenceCallRemoved(device=" + device + ", conference=" + call + "): ")
                            + "Service not available");
            return;
        }

        BluetoothCallingDevice callingDevice = service.getCallingDevice(device);
        if (callingDevice == null) {
            Log.w(
                    TAG,
                    ("onConferenceCallRemoved(device=" + device + ", conference=" + call + "): ")
                            + "Device doesn't exist");
            return;
        }

        Log.d(TAG, "onConferenceCallRemoved(device=" + device + ", conference=" + call + ")");

        callingDevice.onConferenceCallRemoved(call);
    }

    /** Send a device conference call state changed event to this service */
    public static void onConferenceCallChanged(BluetoothDevice device, ConferenceCall call) {
        BluetoothCallingConnectionService service = getInstance();
        if (service == null) {
            Log.w(
                    TAG,
                    ("onConferenceCallChanged(device=" + device + ", conference=" + call + "): ")
                            + "Service not available");
            return;
        }

        BluetoothCallingDevice callingDevice = service.getCallingDevice(device);
        if (callingDevice == null) {
            Log.w(
                    TAG,
                    ("onConferenceCallChanged(device=" + device + ", conference=" + call + "): ")
                            + "Device doesn't exist");
            return;
        }

        Log.d(TAG, "onConferenceCallChanged(device=" + device + ", conference=" + call + ")");

        callingDevice.onConferenceCallChanged(call);
    }

    // -------------------------------------------------------------------------------------------//
    // TELECOM CONNECTION SERVICE FUNCTIONS                                                       //
    // -------------------------------------------------------------------------------------------//

    // This method is called whenever there is a new incoming call
    @Override
    public Connection onCreateIncomingConnection(
            PhoneAccountHandle handle, ConnectionRequest request) {
        BluetoothCallingDevice callingDevice = getCallingDevice(handle);
        ParcelUuid parcelUuid =
                request.getExtras().getParcelable(TelecomManager.EXTRA_INCOMING_CALL_EXTRAS);
        UUID uuid = (parcelUuid != null ? parcelUuid.getUuid() : null);
        if (callingDevice == null) {
            Log.w(
                    TAG,
                    ("onCreateIncomingConnection(handle=" + handle + ", uuid=" + uuid + "): ")
                            + "Device doesn't exist");
            return Connection.createFailedConnection(new DisconnectCause(DisconnectCause.ERROR));
        }

        BluetoothConnection connection = callingDevice.onCreateIncomingConnection(uuid);
        if (connection == null) {
            Log.w(
                    TAG,
                    ("onCreateIncomingConnection(handle=" + handle + ", uuid=" + uuid + "): ")
                            + "Call does not exist");
            return Connection.createFailedConnection(new DisconnectCause(DisconnectCause.ERROR));
        }

        Log.d(
                TAG,
                ("onCreateIncomingConnection(handle=" + handle + ", uuid=" + uuid + "): ")
                        + ("created connection=" + connection));

        return connection;
    }

    // This method is called when we notify Telecom of an incoming call, but Telecom is in a state
    // where it knows it cannot accept a call (e.g. emergency call in progress)
    @Override
    public void onCreateIncomingConnectionFailed(
            PhoneAccountHandle handle, ConnectionRequest request) {
        BluetoothCallingDevice callingDevice = getCallingDevice(handle);
        ParcelUuid parcelUuid =
                request.getExtras().getParcelable(TelecomManager.EXTRA_INCOMING_CALL_EXTRAS);
        UUID uuid = (parcelUuid != null ? parcelUuid.getUuid() : null);
        if (callingDevice == null) {
            Log.w(
                    TAG,
                    ("onCreateIncomingConnectionFailed(handle=" + handle + ", uuid=" + uuid + "): ")
                            + "Device doesn't exist");
            return;
        }

        Log.w(
                TAG,
                ("onCreateIncomingConnectionFailed(handle=" + handle + ", uuid=" + uuid + "): ")
                        + "Notify device block");

        callingDevice.onCreateIncomingConnectionFailed(uuid);
    }

    // This method is called *only if* our local device is used to place an outgoing call
    @Override
    public Connection onCreateOutgoingConnection(
            PhoneAccountHandle handle, ConnectionRequest request) {
        BluetoothCallingDevice callingDevice = getCallingDevice(handle);
        Uri address = request.getAddress();
        if (callingDevice == null) {
            Log.w(
                    TAG,
                    ("onCreateOutgoingConnection(handle=" + handle + ", address=" + address + "): ")
                            + "Device doesn't exist");
            return Connection.createFailedConnection(new DisconnectCause(DisconnectCause.ERROR));
        }

        BluetoothConnection connection = callingDevice.onCreateOutgoingConnection(address);
        if (connection == null) {
            Log.w(
                    TAG,
                    ("onCreateOutgoingConnection(handle=" + handle + ", address=" + address + "): ")
                            + "Failed to place call");
            return Connection.createFailedConnection(new DisconnectCause(DisconnectCause.ERROR));
        }

        Log.d(
                TAG,
                ("onCreateOutgoingConnection(handle=" + handle + ", address=" + address + "): ")
                        + ("created connection=" + connection));

        return connection;
    }

    // This method is called when:
    // 1. An outgoing call is created from the remote device instead originating on this device
    // 2. Existing calls are synchronized from the remote device upon connection establishment
    @Override
    public Connection onCreateUnknownConnection(
            PhoneAccountHandle handle, ConnectionRequest request) {
        BluetoothCallingDevice callingDevice = getCallingDevice(handle);
        ParcelUuid parcelUuid =
                request.getExtras().getParcelable(TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS);
        UUID uuid = (parcelUuid != null ? parcelUuid.getUuid() : null);
        if (callingDevice == null) {
            Log.w(
                    TAG,
                    ("onCreateUnknownConnection(handle=" + handle + ", uuid=" + uuid + "): ")
                            + "Device doesn't exist");
            return Connection.createFailedConnection(new DisconnectCause(DisconnectCause.ERROR));
        }

        BluetoothConnection connection = callingDevice.onCreateUnknownConnection(uuid);
        if (connection == null) {
            Log.w(
                    TAG,
                    ("onCreateUnknownConnection(handle=" + handle + ", uuid=" + uuid + "): ")
                            + "Call does not exist");
            return Connection.createFailedConnection(new DisconnectCause(DisconnectCause.ERROR));
        }

        Log.d(
                TAG,
                ("onCreateUnknownConnection(handle=" + handle + ", uuid=" + uuid + "): ")
                        + ("created connection=" + connection));

        return connection;
    }

    @Override
    public void onConference(Connection conn1, Connection conn2) {
        if (!(conn1 instanceof BluetoothConnection btConn1)) {
            Log.w(
                    TAG,
                    "onConference("
                            + ("connection1=" + conn1)
                            + (", connection2=" + conn2)
                            + ("): Connection 1 is not a BluetoothConnection"));
            return;
        }

        if (!(conn2 instanceof BluetoothConnection btConn2)) {
            Log.w(
                    TAG,
                    "onConference("
                            + ("connection1=" + conn1)
                            + (", connection2=" + conn2)
                            + ("): Connection 2 is not a BluetoothConnection"));
            return;
        }

        BluetoothDevice bd1 = btConn1.getDevice();
        BluetoothDevice bd2 = btConn2.getDevice();

        // We can only conference two connections on same device
        if (!Objects.equals(bd1, bd2)) {
            Log.w(
                    TAG,
                    "onConference("
                            + ("connection1=" + btConn1)
                            + (", connection2=" + btConn2)
                            + "): Cannot conference calls from two different devices"
                            + (", device1=" + bd1)
                            + (", device2=" + bd2));
            return;
        }

        BluetoothCallingDevice callingDevice = getCallingDevice(bd1);
        if (callingDevice == null) {
            Log.w(
                    TAG,
                    "onConference("
                            + ("connection1=" + btConn1)
                            + (", connection2=" + btConn2)
                            + ("): Conference changed but device doesn't exist, device=" + bd1));
            return;
        }

        Log.d(TAG, "onConference(connection1=" + btConn1 + ", connection2=" + btConn2 + ")");

        callingDevice.onConference(btConn1, btConn2);
    }

    /** Called when a connection is added. */
    // NOTE: We would strongly prefer to use onCreateConnectionComplete (or really, not have to do
    // this at all), but onCreateConnectionComplete doesn't support unknown connections. Telecom
    // historically has had lifecycle and event race conditions with Connections, which can cause
    // events and state changes on Connections and Conferences to be dropped or ignored if done at
    // the wrong time. Telecom's documentation even indicates this. While they're solving many of
    // the issues, they still have introduced callback functions to try to give ConnectionServices
    // a signal to know the Connection is safe to use. These issues are particularly true for
    // conference management, as adding a child too early causes that association to be forever
    // missed. onCreateConnectionComplete is the *preferred* signal from Telecom that TelecomService
    // recognizes a Connection/Call. onConnectionAdded on the other hand happens slightly before the
    // Connection is completely safe. But, it supports unknown Connections. We post with a short
    // delay in the device registry to get around this.
    public void onConnectionAdded(@NonNull Connection connection) {
        // TODO: remove this if Telecom can provide a onCreateConnectionComplete() callback for
        // unknown calls.
        // Note: the 150ms time is arbitrary.
        mHandler.postDelayed(
                () -> {
                    if (!(connection instanceof BluetoothConnection btConnection)) {
                        Log.w(
                                TAG,
                                "onConnectionAdded("
                                        + ("connection=" + connection)
                                        + ("): Connection is not a BluetoothConnection"));
                        return;
                    }

                    BluetoothDevice device = btConnection.getDevice();
                    BluetoothCallingDevice callingDevice = getCallingDevice(device);
                    if (callingDevice == null) {
                        Log.w(
                                TAG,
                                ("onConnectionAdded(connection=" + btConnection + "): ")
                                        + "Device doesn't exist");
                        return;
                    }

                    Log.i(TAG, "onConnectionAdded(connection= " + btConnection + ")");

                    callingDevice.onConnectionAssociated(btConnection);
                },
                TELECOM_CONNECTION_ASSOCIATION_SETTLE_TIME_MS);
    }

    // -------------------------------------------------------------------------------------------//
    // DEVICE MANAGEMENT                                                                          //
    // -------------------------------------------------------------------------------------------//

    PhoneAccount createAccount(BluetoothDevice device) {
        Uri addr =
                Uri.fromParts(
                        BluetoothCallingConnectionService.URI_SCHEME, device.getAddress(), null);
        PhoneAccountHandle handle =
                new PhoneAccountHandle(
                        new ComponentName(this, BluetoothCallingConnectionService.class),
                        device.getAddress());

        int capabilities =
                PhoneAccount.CAPABILITY_CALL_PROVIDER
                        | PhoneAccount.CAPABILITY_PLACE_EMERGENCY_CALLS;

        PhoneAccount account =
                new PhoneAccount.Builder(handle, "bt_calling-" + device.toString())
                        .setAddress(addr)
                        .setSupportedUriSchemes(Arrays.asList(PhoneAccount.SCHEME_TEL))
                        .setCapabilities(capabilities)
                        .build();
        Log.d(TAG, "createAccount(device=" + device + "): created account=" + account);
        return account;
    }

    private BluetoothDevice getDevice(PhoneAccountHandle handle) {
        PhoneAccount account = mTelecomManager.getPhoneAccount(handle);
        if (account == null) {
            Log.w(TAG, "getDevice(handle=" + handle + "): no account for handle");
            return null;
        }
        String btAddr = account.getAddress().getSchemeSpecificPart();
        BluetoothAdapter adapter = getSystemService(BluetoothManager.class).getAdapter();
        BluetoothDevice device = adapter.getRemoteDevice(btAddr);
        Log.v(TAG, "getDevice(handle=" + handle + "): device=" + device);
        return device;
    }

    private Map<BluetoothDevice, BluetoothCallingDevice> getCallingDevices() {
        return mDevices;
    }

    synchronized BluetoothCallingDevice getCallingDevice(BluetoothDevice device) {
        Log.d(TAG, "getCallingDevice(device=" + device + ")");
        if (device == null) {
            return null;
        }
        return mDevices.get(device);
    }

    synchronized BluetoothCallingDevice getCallingDevice(PhoneAccountHandle handle) {
        Log.d(TAG, "getCallingDevice(handle=" + handle + ")");
        BluetoothDevice device = getDevice(handle);
        if (device == null) {
            return null;
        }
        return mDevices.get(device);
    }

    synchronized BluetoothCallingDevice createCallingDevice(BluetoothDevice device) {
        if (mDevices.containsKey(device)) {
            Log.w(TAG, "createCallingDevice(device=" + device + "): device already exists");
            return null;
        }

        Log.d(TAG, "createCallingDevice(device=" + device + ")");

        BluetoothCallingDevice callingDevice = new BluetoothCallingDevice(device, this);
        mDevices.put(device, callingDevice);
        return callingDevice;
    }

    synchronized void removeCallingDevice(BluetoothDevice device) {
        BluetoothCallingDevice callingDevice = mDevices.remove(device);
        if (callingDevice == null) {
            Log.w(TAG, "removeCallingDevice(device=" + device + "): Device doesn't exist");
            return;
        }

        Log.d(TAG, "removeCallingDevice(device=" + device + ")");

        callingDevice.cleanup();
    }

    private synchronized void disconnectAll() {
        Log.d(TAG, "disconnectAll()");
        for (Iterator<Map.Entry<BluetoothDevice, BluetoothCallingDevice>> it =
                        mDevices.entrySet().iterator();
                it.hasNext(); ) {
            it.next().getValue().cleanup();
            it.remove();
        }
    }

    // -------------------------------------------------------------------------------------------//
    // UTILITIES AND DEBUG                                                                        //
    // -------------------------------------------------------------------------------------------//

    /** Dump the state of the BluetoothCallingConnectionService and internal objects */
    public static void dump(StringBuilder sb) {
        BluetoothCallingConnectionService instance = getInstance();
        sb.append("  BluetoothCallingConnectionService:\n");

        if (instance == null) {
            sb.append("    null\n");
            return;
        }

        // TODO(Flags.callAudioServer): Remove this entire if/else on flag cleanup
        if (Flags.callAudioServer()) {
            sb.append("\n    provider=CallAudioServer\n");
        } else {
            sb.append("\n    provider=HeadsetClientService\n");
        }

        sb.append("    Devices (size=").append(instance.getCallingDevices().size()).append("):\n");
        for (BluetoothCallingDevice device : instance.getCallingDevices().values()) {
            sb.append("      ").append(device.getDevice()).append("\n");
            sb.append("        Account: ").append(device.getAccount()).append("\n");

            Map<UUID, BluetoothConnection> calls = device.getCalls();
            sb.append("        Calls (size=").append(calls.size()).append("):");
            for (BluetoothConnection connection : calls.values()) {
                sb.append("\n          ").append(connection.dump());
            }
            sb.append("\n");

            BluetoothConference conference = device.getConference();
            sb.append("        Conferences:");
            if (conference != null) {
                sb.append("\n          ").append(conference.dump());
            }
            sb.append("\n");
        }
    }
}
