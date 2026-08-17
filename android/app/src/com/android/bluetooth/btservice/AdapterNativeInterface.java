/*
 * Copyright (C) 2023 The Android Open Source Project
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

import static android.bluetooth.BluetoothDevice.TRANSPORT_AUTO;

import android.annotation.NonNull;
import android.annotation.Nullable;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.OobData;

import com.android.bluetooth.Util;

import java.io.FileDescriptor;
import java.lang.annotation.Native;

public class AdapterNativeInterface {
    @Native private AdapterNativeCallback mNativeCallback;

    AdapterNativeInterface() {}

    @Nullable
    AdapterNativeCallback getCallbacks() {
        return mNativeCallback;
    }

    boolean init(
            @NonNull AdapterService service,
            @NonNull AdapterProperties adapterProperties,
            boolean startRestricted,
            boolean isCommonCriteriaMode,
            int configCompareResult,
            @NonNull String hciInstanceName) {
        mNativeCallback = new AdapterNativeCallback(service, adapterProperties);
        return initNative(
                startRestricted, isCommonCriteriaMode, configCompareResult, hciInstanceName);
    }

    void cleanup() {
        cleanupNative();
    }

    void enable(@NonNull String localName) {
        enableNative(localName);
    }

    void disable() {
        disableNative();
    }

    boolean setScanMode(int mode) {
        return setScanModeNative(mode);
    }

    void setLocalName(@NonNull String localName) {
        setLocalNameNative(localName);
    }

    boolean setAdapterProperty(int type, @NonNull byte[] val) {
        return setAdapterPropertyNative(type, val);
    }

    boolean getAdapterProperty(int type) {
        return getAdapterPropertyNative(type);
    }

    boolean setDeviceProperty(@NonNull BluetoothDevice device, int type, @NonNull byte[] val) {
        return setDevicePropertyNative(Util.getByteAddress(device), type, val);
    }

    boolean getDeviceProperty(@NonNull BluetoothDevice device, int type) {
        return getDevicePropertyNative(Util.getByteAddress(device), type);
    }

    boolean createBond(@NonNull BluetoothDevice device, int transport) {
        return createBondNative(Util.getByteAddress(device), device.getAddressType(), transport);
    }

    boolean createBondOutOfBand(
            @NonNull BluetoothDevice device,
            int transport,
            @Nullable OobData p192Data,
            @Nullable OobData p256Data) {
        return createBondOutOfBandNative(
                Util.getByteAddress(device), transport, p192Data, p256Data);
    }

    int removeBond(@NonNull BluetoothDevice device) {
        return removeBondNative(Util.getByteAddress(device));
    }

    boolean cancelBond(@NonNull BluetoothDevice device) {
        return cancelBondNative(Util.getByteAddress(device));
    }

    boolean pairingIsBusy() {
        return pairingIsBusyNative();
    }

    void generateLocalOobData(int transport) {
        generateLocalOobDataNative(transport);
    }

    boolean sdpSearch(@NonNull BluetoothDevice device, @NonNull byte[] uuid) {
        return sdpSearchNative(Util.getByteAddress(device), uuid);
    }

    boolean startDiscovery() {
        return startDiscoveryNative();
    }

    boolean cancelDiscovery() {
        return cancelDiscoveryNative();
    }

    boolean pinReply(
            @NonNull BluetoothDevice device, boolean accept, int len, @NonNull byte[] pin) {
        return pinReplyNative(Util.getByteAddress(device), accept, len, pin);
    }

    boolean sspReply(@NonNull BluetoothDevice device, int type, boolean accept, int passkey) {
        return sspReplyNative(Util.getByteAddress(device), type, accept, passkey);
    }

    boolean getRemoteServices(@NonNull BluetoothDevice device, int transport) {
        return getRemoteServicesNative(Util.getByteAddress(device), transport);
    }

    boolean getRemoteMasInstances(@NonNull BluetoothDevice device) {
        return getRemoteMasInstancesNative(Util.getByteAddress(device));
    }

    int readEnergyInfo() {
        return readEnergyInfoNative();
    }

    void dump(@NonNull FileDescriptor fd, @NonNull String[] arguments) {
        dumpNative(fd, arguments);
    }

    @NonNull
    byte[] obfuscateAddress(@NonNull BluetoothDevice device) {
        return obfuscateAddressNative(Util.getByteAddress(device));
    }

    boolean setBufferLengthMillis(int codec, int value) {
        return setBufferLengthMillisNative(codec, value);
    }

    int getMetricId(@NonNull BluetoothDevice device) {
        return getMetricIdNative(Util.getByteAddress(device));
    }

    int connectSocket(
            @NonNull byte[] address, // TODO require getBrEdrAddress to return a BluetoothDevice
            int type,
            @NonNull byte[] uuid,
            int port,
            int flag,
            int callingUid,
            int dataPath,
            @NonNull String socketName,
            long hubId,
            long endpointId,
            int maximumPacketSize) {
        return connectSocketNative(
                address,
                type,
                uuid,
                port,
                flag,
                callingUid,
                dataPath,
                socketName,
                hubId,
                endpointId,
                maximumPacketSize);
    }

    int createSocketChannel(
            int type,
            @Nullable String serviceName,
            @NonNull byte[] uuid,
            int port,
            int flag,
            int callingUid,
            int dataPath,
            @NonNull String socketName,
            long hubId,
            long endpointId,
            int maximumPacketSize) {
        return createSocketChannelNative(
                type,
                serviceName,
                uuid,
                port,
                flag,
                callingUid,
                dataPath,
                socketName,
                hubId,
                endpointId,
                maximumPacketSize);
    }

    void requestMaximumTxDataLength(@NonNull BluetoothDevice device) {
        requestMaximumTxDataLengthNative(Util.getByteAddress(device));
    }

    boolean allowLowLatencyAudio(boolean allowed, @NonNull BluetoothDevice device) {
        return allowLowLatencyAudioNative(allowed, Util.getByteAddress(device));
    }

    void metadataChanged(@NonNull BluetoothDevice device, int key, @Nullable byte[] value) {
        metadataChangedNative(Util.getBytesFromAddress(device.getAddress()), key, value);
    }

    boolean interopMatchAddrOrName(@NonNull String featureName, @NonNull String address) {
        return interopMatchAddrOrNameNative(featureName, address);
    }

    int getRemotePbapPceVersion(@NonNull String address) {
        return getRemotePbapPceVersionNative(address);
    }

    boolean pbapPseDynamicVersionUpgradeIsEnabled() {
        return pbapPseDynamicVersionUpgradeIsEnabledNative();
    }

    boolean clearEventFilter() {
        return clearEventFilterNative();
    }

    boolean disconnectAllAcls() {
        return disconnectAllAclsNative();
    }

    boolean disconnectAllAcls(@NonNull BluetoothDevice device) {
        return disconnectAcl(device, TRANSPORT_AUTO);
    }

    boolean disconnectAcl(@NonNull BluetoothDevice device, int transport) {
        return disconnectAclNative(Util.getBytesFromAddress(device.getAddress()), transport);
    }

    boolean allowWakeByHid() {
        return allowWakeByHidNative();
    }

    boolean setSuspendState(boolean suspend) {
        return setSuspendStateNative(suspend);
    }

    boolean startTakSession(@NonNull BluetoothDevice device, @NonNull byte[] key) {
        return startTakSessionNative(Util.getBytesFromAddress(device.getAddress()), key);
    }

    private native boolean initNative(
            boolean startRestricted,
            boolean isCommonCriteriaMode,
            int configCompareResult,
            @NonNull String hciInstanceName);

    private native void cleanupNative();

    private native void enableNative(@NonNull String localName);

    private native void disableNative();

    private native boolean setScanModeNative(int mode);

    private native void setLocalNameNative(@NonNull String localName);

    private native boolean setAdapterPropertyNative(int type, @NonNull byte[] val);

    private native boolean getAdapterPropertyNative(int type);

    private native boolean setDevicePropertyNative(
            @NonNull byte[] address, int type, @NonNull byte[] val);

    private native boolean getDevicePropertyNative(@NonNull byte[] address, int type);

    private native boolean createBondNative(
            @NonNull byte[] address, int addressType, int transport);

    private native boolean createBondOutOfBandNative(
            @NonNull byte[] address,
            int transport,
            @Nullable OobData p192Data,
            @Nullable OobData p256Data);

    private native int removeBondNative(@NonNull byte[] address);

    private native boolean cancelBondNative(@NonNull byte[] address);

    private native boolean pairingIsBusyNative();

    private native void generateLocalOobDataNative(int transport);

    private native boolean sdpSearchNative(@NonNull byte[] address, @NonNull byte[] uuid);

    private native boolean startDiscoveryNative();

    private native boolean cancelDiscoveryNative();

    private native boolean pinReplyNative(
            @NonNull byte[] address, boolean accept, int len, @NonNull byte[] pin);

    private native boolean sspReplyNative(
            @NonNull byte[] address, int type, boolean accept, int passkey);

    private native boolean getRemoteServicesNative(@NonNull byte[] address, int transport);

    private native boolean getRemoteMasInstancesNative(@NonNull byte[] address);

    private native int readEnergyInfoNative();

    private native void dumpNative(@NonNull FileDescriptor fd, @NonNull String[] arguments);

    private native @NonNull byte[] obfuscateAddressNative(@NonNull byte[] address);

    private native boolean setBufferLengthMillisNative(int codec, int value);

    private native int getMetricIdNative(@NonNull byte[] address);

    private native int connectSocketNative(
            @NonNull byte[] address,
            int type,
            @NonNull byte[] uuid,
            int port,
            int flag,
            int callingUid,
            int dataPath,
            @NonNull String socketName,
            long hubId,
            long endpointId,
            int maximumPacketSize);

    private native int createSocketChannelNative(
            int type,
            @Nullable String serviceName,
            @NonNull byte[] uuid,
            int port,
            int flag,
            int callingUid,
            int dataPath,
            @NonNull String socketName,
            long hubId,
            long endpointId,
            int maximumPacketSize);

    private native void requestMaximumTxDataLengthNative(@NonNull byte[] address);

    private native boolean allowLowLatencyAudioNative(boolean allowed, @NonNull byte[] address);

    private native void metadataChangedNative(
            @NonNull byte[] address, int key, @Nullable byte[] value);

    private native boolean interopMatchAddrOrNameNative(
            @NonNull String featureName, @NonNull String address);

    private native void interopDatabaseAddRemoveAddrNative(
            boolean doAdd, @NonNull String featureName, @NonNull String address, int length);

    private native void interopDatabaseAddRemoveNameNative(
            boolean doAdd, @NonNull String featureName, @NonNull String name);

    private native int getRemotePbapPceVersionNative(@NonNull String address);

    private native boolean pbapPseDynamicVersionUpgradeIsEnabledNative();

    private native boolean clearEventFilterNative();

    private native boolean disconnectAllAclsNative();

    private native boolean disconnectAclNative(@NonNull byte[] address, int transport);

    private native boolean allowWakeByHidNative();

    private native boolean setSuspendStateNative(boolean suspend);

    private native boolean startTakSessionNative(@NonNull byte[] address, @NonNull byte[] key);
}
