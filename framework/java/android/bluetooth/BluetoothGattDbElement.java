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

import android.annotation.FlaggedApi;
import android.annotation.Hide;
import android.annotation.NonNull;
import android.annotation.RequiresNoPermission;
import android.annotation.SystemApi;
import android.os.Parcel;
import android.os.Parcelable;

import com.android.bluetooth.flags.Flags;

import java.util.UUID;

/**
 * Represents a single element (Service, Characteristic, or Descriptor) of a GATT database. This
 * class is used to explicitly provide a GATT database structure with exact handles, which is
 * required for robust caching and discovery optimizations.
 */
@Hide
@SystemApi
@FlaggedApi(Flags.FLAG_PRELOAD_GATT_DATABASE)
public final class BluetoothGattDbElement implements Parcelable {

    /** GATT element type: Primary Service. */
    @Hide @SystemApi public static final int TYPE_PRIMARY_SERVICE = 0;

    /** GATT element type: Secondary Service. */
    @Hide @SystemApi public static final int TYPE_SECONDARY_SERVICE = 1;

    /** GATT element type: Included Service. */
    @Hide @SystemApi public static final int TYPE_INCLUDED_SERVICE = 2;

    /** GATT element type: Characteristic. */
    @Hide @SystemApi public static final int TYPE_CHARACTERISTIC = 3;

    /** GATT element type: Descriptor. */
    @Hide @SystemApi public static final int TYPE_DESCRIPTOR = 4;

    private final int mType;
    private final UUID mUuid;
    private final int mAttributeHandle;
    private final int mStartHandle;
    private final int mEndHandle;
    private final int mProperties;
    private final int mExtendedProperties;
    private final int mPermissions;

    private BluetoothGattDbElement(
            int type,
            UUID uuid,
            int attributeHandle,
            int startHandle,
            int endHandle,
            int properties,
            int extendedProperties,
            int permissions) {
        mType = type;
        mUuid = uuid;
        mAttributeHandle = attributeHandle;
        mStartHandle = startHandle;
        mEndHandle = endHandle;
        mProperties = properties;
        mExtendedProperties = extendedProperties;
        mPermissions = permissions;
    }

    private BluetoothGattDbElement(Parcel in) {
        mType = in.readInt();
        long mostSigBits = in.readLong();
        long leastSigBits = in.readLong();
        mUuid = new UUID(mostSigBits, leastSigBits);
        mAttributeHandle = in.readInt();
        mStartHandle = in.readInt();
        mEndHandle = in.readInt();
        mProperties = in.readInt();
        mExtendedProperties = in.readInt();
        mPermissions = in.readInt();
    }

    /**
     * Creates a primary service element.
     *
     * @param uuid The UUID of the primary service.
     * @param startHandle The start handle of the service.
     * @param endHandle The end handle of the service.
     * @return A new BluetoothGattDbElement representing the primary service.
     */
    @NonNull
    static BluetoothGattDbElement createPrimaryService(
            @NonNull UUID uuid, int startHandle, int endHandle) {
        return new BluetoothGattDbElement(
                TYPE_PRIMARY_SERVICE, uuid, startHandle, startHandle, endHandle, 0, 0, 0);
    }

    /**
     * Creates a secondary service element.
     *
     * @param uuid The UUID of the secondary service.
     * @param startHandle The start handle of the service.
     * @param endHandle The end handle of the service.
     * @return A new BluetoothGattDbElement representing the secondary service.
     */
    @NonNull
    static BluetoothGattDbElement createSecondaryService(
            @NonNull UUID uuid, int startHandle, int endHandle) {
        return new BluetoothGattDbElement(
                TYPE_SECONDARY_SERVICE, uuid, startHandle, startHandle, endHandle, 0, 0, 0);
    }

    /**
     * Creates an included service element.
     *
     * @param attributeHandle The handle of the included service declaration.
     * @param startHandle The start handle of the included service.
     * @param endHandle The end handle of the included service.
     * @param uuid The UUID of the included service.
     * @return A new BluetoothGattDbElement representing the included service.
     */
    @NonNull
    static BluetoothGattDbElement createIncludedService(
            int attributeHandle, int startHandle, int endHandle, @NonNull UUID uuid) {
        return new BluetoothGattDbElement(
                TYPE_INCLUDED_SERVICE, uuid, attributeHandle, startHandle, endHandle, 0, 0, 0);
    }

    /**
     * Creates a characteristic element.
     *
     * @param declarationHandle The handle of the characteristic declaration.
     * @param valueHandle The handle of the characteristic value.
     * @param uuid The UUID of the characteristic.
     * @param properties The properties of the characteristic.
     * @return A new BluetoothGattDbElement representing the characteristic.
     */
    @NonNull
    static BluetoothGattDbElement createCharacteristic(
            int declarationHandle, int valueHandle, @NonNull UUID uuid, int properties) {
        return new BluetoothGattDbElement(
                TYPE_CHARACTERISTIC, uuid, valueHandle, declarationHandle, 0, properties, 0, 0);
    }

    /**
     * Creates a descriptor element.
     *
     * @param attributeHandle The handle of the descriptor.
     * @param uuid The UUID of the descriptor.
     * @return A new BluetoothGattDbElement representing the descriptor.
     */
    @NonNull
    static BluetoothGattDbElement createDescriptor(int attributeHandle, @NonNull UUID uuid) {
        return new BluetoothGattDbElement(TYPE_DESCRIPTOR, uuid, attributeHandle, 0, 0, 0, 0, 0);
    }

    /**
     * Creates a descriptor element with extended properties. Use this for 0x2900 descriptors.
     *
     * @param attributeHandle The handle of the descriptor.
     * @param uuid The UUID of the descriptor.
     * @param extendedProperties The extended properties value.
     * @return A new BluetoothGattDbElement representing the descriptor.
     */
    @NonNull
    static BluetoothGattDbElement createDescriptor(
            int attributeHandle, @NonNull UUID uuid, int extendedProperties) {
        return new BluetoothGattDbElement(
                TYPE_DESCRIPTOR, uuid, attributeHandle, 0, 0, 0, extendedProperties, 0);
    }

    /**
     * Gets the type of the GATT element.
     *
     * @return The element type.
     */
    @Hide
    @SystemApi
    @RequiresNoPermission
    public int getType() {
        return mType;
    }

    /**
     * Gets the UUID of the GATT element.
     *
     * @return The element UUID.
     */
    @Hide
    @SystemApi
    @NonNull
    @RequiresNoPermission
    public UUID getUuid() {
        return mUuid;
    }

    /**
     * Gets the attribute handle of the GATT element.
     *
     * @return The attribute handle.
     */
    @Hide
    @SystemApi
    @RequiresNoPermission
    public int getAttributeHandle() {
        return mAttributeHandle;
    }

    /**
     * Gets the start handle of the GATT element.
     *
     * @return The start handle.
     */
    @Hide
    @SystemApi
    @RequiresNoPermission
    public int getStartHandle() {
        return mStartHandle;
    }

    /**
     * Gets the end handle of the GATT element.
     *
     * @return The end handle.
     */
    @Hide
    @SystemApi
    @RequiresNoPermission
    public int getEndHandle() {
        return mEndHandle;
    }

    /**
     * Gets the properties of the characteristic.
     *
     * @return The characteristic properties.
     */
    @Hide
    @SystemApi
    @RequiresNoPermission
    public int getProperties() {
        return mProperties;
    }

    /**
     * Gets the extended properties of the descriptor.
     *
     * @return The extended properties.
     */
    @Hide
    @SystemApi
    @RequiresNoPermission
    public int getExtendedProperties() {
        return mExtendedProperties;
    }

    /**
     * Gets the permissions of the GATT element.
     *
     * @return The element permissions.
     */
    @Hide
    @SystemApi
    @RequiresNoPermission
    public int getPermissions() {
        return mPermissions;
    }

    @Override
    @RequiresNoPermission
    public int describeContents() {
        return 0;
    }

    @Override
    @RequiresNoPermission
    public void writeToParcel(@NonNull Parcel out, int flags) {
        out.writeInt(mType);
        out.writeLong(mUuid.getMostSignificantBits());
        out.writeLong(mUuid.getLeastSignificantBits());
        out.writeInt(mAttributeHandle);
        out.writeInt(mStartHandle);
        out.writeInt(mEndHandle);
        out.writeInt(mProperties);
        out.writeInt(mExtendedProperties);
        out.writeInt(mPermissions);
    }

    /** CREATOR for Parcelable implementation. */
    public static final @NonNull Parcelable.Creator<BluetoothGattDbElement> CREATOR =
            new Parcelable.Creator<BluetoothGattDbElement>() {
                @Override
                public BluetoothGattDbElement createFromParcel(@NonNull Parcel in) {
                    return new BluetoothGattDbElement(in);
                }

                @Override
                public BluetoothGattDbElement[] newArray(int size) {
                    return new BluetoothGattDbElement[size];
                }
            };
}
