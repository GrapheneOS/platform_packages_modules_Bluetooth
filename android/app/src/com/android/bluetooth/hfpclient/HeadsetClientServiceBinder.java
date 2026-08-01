/*
 * Copyright (C) 2025 The Android Open Source Project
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

import static android.Manifest.permission.BLUETOOTH_CONNECT;
import static android.Manifest.permission.BLUETOOTH_PRIVILEGED;
import static android.bluetooth.BluetoothHeadsetClient.EXTRA_BATTERY_LEVEL;
import static android.bluetooth.BluetoothHeadsetClient.EXTRA_NETWORK_ROAMING;
import static android.bluetooth.BluetoothHeadsetClient.EXTRA_NETWORK_SIGNAL_STRENGTH;
import static android.bluetooth.BluetoothHeadsetClient.EXTRA_NETWORK_STATUS;
import static android.bluetooth.BluetoothHeadsetClient.EXTRA_OPERATOR_NAME;
import static android.bluetooth.BluetoothHeadsetClient.EXTRA_SUBSCRIBER_INFO;
import static android.bluetooth.BluetoothProfile.CONNECTION_POLICY_UNKNOWN;
import static android.bluetooth.BluetoothProfile.STATE_DISCONNECTED;

import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.NETWORK_STATE_AVAILABLE;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.NETWORK_STATE_NOT_AVAILABLE;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.SERVICE_TYPE_HOME;
import static com.android.bluetooth.hfpclient.HeadsetClientHalConstants.SERVICE_TYPE_ROAMING;

import android.annotation.RequiresPermission;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothHeadsetClient;
import android.bluetooth.BluetoothHeadsetClient.NetworkServiceState;
import android.bluetooth.BluetoothHeadsetClientCall;
import android.bluetooth.IBluetoothHeadsetClient;
import android.content.AttributionSource;
import android.os.Bundle;

import com.android.bluetooth.PermissionUtil;
import com.android.bluetooth.Util;
import com.android.bluetooth.profile.ProfileService.IProfileServiceBinder;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;

/** Handlers for incoming service calls */
class HeadsetClientServiceBinder extends IBluetoothHeadsetClient.Stub
        implements IProfileServiceBinder {
    private static final String TAG = HeadsetClientServiceBinder.class.getSimpleName();

    private HeadsetClientService mService;

    HeadsetClientServiceBinder(HeadsetClientService svc) {
        mService = svc;
    }

    @Override
    public void cleanup() {
        mService = null;
    }

    @RequiresPermission(BLUETOOTH_CONNECT)
    private HeadsetClientService getService(AttributionSource source) {
        HeadsetClientService service = mService;

        if (Util.isInstrumentationTestMode()) {
            return service;
        }

        if (!Util.checkProfileAvailable(service, TAG)
                || !PermissionUtil.callerIsSystemOrActiveOrManagedUser(service, TAG)
                || !PermissionUtil.enforceConnectForDataDelivery(service, source, TAG)) {
            return null;
        }

        return service;
    }

    @Override
    public boolean connect(BluetoothDevice device, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return false;
        }
        service.associateDevice(device, source);
        return service.connect(device);
    }

    @Override
    public boolean disconnect(BluetoothDevice device, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return false;
        }
        return service.disconnect(device);
    }

    @Override
    public List<BluetoothDevice> getConnectedDevices(AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return Collections.emptyList();
        }

        service.enforceCallingPermission(BLUETOOTH_PRIVILEGED, null);
        return service.getConnectedDevices();
    }

    @Override
    public List<BluetoothDevice> getDevicesMatchingConnectionStates(
            int[] states, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return Collections.emptyList();
        }

        service.enforceCallingPermission(BLUETOOTH_PRIVILEGED, null);
        return service.getDevicesMatchingConnectionStates(states);
    }

    @Override
    public int getConnectionState(BluetoothDevice device, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return STATE_DISCONNECTED;
        }

        service.enforceCallingPermission(BLUETOOTH_PRIVILEGED, null);
        return service.getConnectionState(device);
    }

    @Override
    public boolean setConnectionPolicy(
            BluetoothDevice device, int connectionPolicy, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return false;
        }

        service.enforceCallingPermission(BLUETOOTH_PRIVILEGED, null);
        service.associateDevice(device, source);
        return service.setConnectionPolicy(device, connectionPolicy);
    }

    @Override
    public int getConnectionPolicy(BluetoothDevice device, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return CONNECTION_POLICY_UNKNOWN;
        }

        service.enforceCallingPermission(BLUETOOTH_PRIVILEGED, null);
        return service.getConnectionPolicy(device);
    }

    @Override
    public boolean startVoiceRecognition(BluetoothDevice device, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return false;
        }
        return service.startVoiceRecognition(device);
    }

    @Override
    public boolean stopVoiceRecognition(BluetoothDevice device, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return false;
        }
        return service.stopVoiceRecognition(device);
    }

    @Override
    public int getAudioState(BluetoothDevice device, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return BluetoothHeadsetClient.STATE_AUDIO_DISCONNECTED;
        }
        return service.getAudioState(device);
    }

    @Override
    public void setAudioRouteAllowed(
            BluetoothDevice device, boolean allowed, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return;
        }
        service.setAudioRouteAllowed(device, allowed);
    }

    @Override
    public boolean getAudioRouteAllowed(BluetoothDevice device, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return false;
        }
        return service.getAudioRouteAllowed(device);
    }

    @Override
    public boolean connectAudio(BluetoothDevice device, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return false;
        }
        return service.connectAudio(device);
    }

    @Override
    public boolean disconnectAudio(BluetoothDevice device, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return false;
        }
        return service.disconnectAudio(device);
    }

    @Override
    public boolean acceptCall(BluetoothDevice device, int flag, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return false;
        }
        return service.acceptCall(device, flag);
    }

    @Override
    public boolean rejectCall(BluetoothDevice device, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return false;
        }
        return service.rejectCall(device);
    }

    @Override
    public boolean holdCall(BluetoothDevice device, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return false;
        }
        return service.holdCall(device);
    }

    @Override
    public boolean terminateCall(
            BluetoothDevice device, BluetoothHeadsetClientCall call, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return false;
        }
        return service.terminateCall(device, call != null ? call.getUUID() : null);
    }

    @Override
    public boolean explicitCallTransfer(BluetoothDevice device, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return false;
        }
        return service.explicitCallTransfer(device);
    }

    @Override
    public boolean enterPrivateMode(BluetoothDevice device, int index, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return false;
        }
        return service.enterPrivateMode(device, index);
    }

    @Override
    public BluetoothHeadsetClientCall dial(
            BluetoothDevice device, String number, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return null;
        }
        HfpClientCall call = service.dial(device, number);
        return (call != null ? call.toLegacyCall() : null);
    }

    @Override
    public List<BluetoothHeadsetClientCall> getCurrentCalls(
            BluetoothDevice device, AttributionSource source) {
        HeadsetClientService service = getService(source);
        List<BluetoothHeadsetClientCall> currentCalls = new ArrayList<>();
        if (service == null) {
            return currentCalls;
        }

        List<HfpClientCall> calls = service.getCurrentCalls(device);
        for (HfpClientCall call : calls) {
            currentCalls.add(call.toLegacyCall());
        }
        return currentCalls;
    }

    @Override
    public boolean sendDTMF(BluetoothDevice device, byte code, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return false;
        }
        return service.sendDTMF(device, code);
    }

    @Override
    public Bundle getCurrentAgEvents(BluetoothDevice device, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return null;
        }

        service.enforceCallingPermission(BLUETOOTH_PRIVILEGED, null);

        NetworkServiceState state = service.getNetworkServiceState(device);
        String subscriberInfo = service.getSubscriberInfo(device);
        int batteryLevel = service.getRemoteBatteryLevel(device);

        if (state == null) {
            return null;
        }

        int networkStatus =
                state.isServiceAvailable() ? NETWORK_STATE_AVAILABLE : NETWORK_STATE_NOT_AVAILABLE;
        int networkServiceType = state.isRoaming() ? SERVICE_TYPE_ROAMING : SERVICE_TYPE_HOME;

        Bundle b = new Bundle();
        b.putInt(EXTRA_NETWORK_STATUS, networkStatus);
        b.putInt(EXTRA_NETWORK_SIGNAL_STRENGTH, state.getSignalStrength());
        b.putInt(EXTRA_NETWORK_ROAMING, networkServiceType);
        b.putInt(EXTRA_BATTERY_LEVEL, batteryLevel);
        b.putString(EXTRA_OPERATOR_NAME, state.getNetworkOperatorName());
        b.putString(EXTRA_SUBSCRIBER_INFO, subscriberInfo);
        return b;
    }

    @Override
    public NetworkServiceState getNetworkServiceState(
            BluetoothDevice device, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return null;
        }

        service.enforceCallingPermission(BLUETOOTH_PRIVILEGED, null);
        return service.getNetworkServiceState(device);
    }

    @Override
    public boolean sendVendorAtCommand(
            BluetoothDevice device, int vendorId, String atCommand, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return false;
        }
        return service.sendVendorAtCommand(device, vendorId, atCommand);
    }

    @Override
    public Bundle getCurrentAgFeatures(BluetoothDevice device, AttributionSource source) {
        HeadsetClientService service = getService(source);
        if (service == null) {
            return null;
        }

        Set<Integer> features = service.getCurrentAgFeatures(device);

        Bundle b = new Bundle();
        if (features.contains(HeadsetClientHalConstants.PEER_FEAT_VOICE_RECOGNITION)) {
            b.putBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_VOICE_RECOGNITION, true);
        }
        if (features.contains(HeadsetClientHalConstants.PEER_FEAT_ENHANCED_CALL_CONTROL)) {
            b.putBoolean(BluetoothHeadsetClient.EXTRA_AG_FEATURE_ECC, true);
        }

        return b;
    }
}
