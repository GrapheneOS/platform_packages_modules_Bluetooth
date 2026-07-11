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
import android.annotation.SuppressLint;
import android.annotation.SystemApi;
import android.os.Parcel;
import android.os.Parcelable;

import com.android.bluetooth.flags.Flags;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Represents a GATT database containing services, characteristics, and descriptors. This class is
 * used to explicitly provide a GATT database structure with exact handles, which is required for
 * robust caching and discovery optimizations.
 *
 * <p>See {@link BluetoothAdapter#preloadGattDatabase} and {@link BluetoothGattDatabaseCallback}.
 */
@Hide
@SystemApi
@FlaggedApi(Flags.FLAG_PRELOAD_GATT_DATABASE)
@SuppressLint("MissingGetterMatchingBuilder")
public final class BluetoothGattDatabase implements Parcelable {

    private final List<BluetoothGattDbElement> mElements;

    private BluetoothGattDatabase(List<BluetoothGattDbElement> elements) {
        mElements = elements;
    }

    private BluetoothGattDatabase(Parcel in) {
        List<BluetoothGattDbElement> elements =
                in.createTypedArrayList(BluetoothGattDbElement.CREATOR);
        mElements = elements != null ? elements : new ArrayList<>();
    }

    /**
     * Gets the list of elements constituting this database.
     *
     * @return the list of database elements.
     */
    @Hide
    @SystemApi
    @NonNull
    @RequiresNoPermission
    public List<BluetoothGattDbElement> getElements() {
        return Collections.unmodifiableList(mElements);
    }

    /**
     * Describes the kinds of special objects contained in this Parcelable instance.
     *
     * @return a bitmask indicating the set of special object types marshaled by this Parcelable
     *     instance.
     */
    @Override
    @RequiresNoPermission
    public int describeContents() {
        return 0;
    }

    /**
     * Flattens this object into a Parcel.
     *
     * @param out The Parcel in which the object should be written.
     * @param flags Additional flags about how the object should be written.
     */
    @Override
    @RequiresNoPermission
    public void writeToParcel(@NonNull Parcel out, int flags) {
        out.writeTypedList(mElements);
    }

    /** CREATOR for Parcelable implementation. */
    public static final @NonNull Parcelable.Creator<BluetoothGattDatabase> CREATOR =
            new Parcelable.Creator<BluetoothGattDatabase>() {
                @Override
                public BluetoothGattDatabase createFromParcel(@NonNull Parcel in) {
                    return new BluetoothGattDatabase(in);
                }

                @Override
                public BluetoothGattDatabase[] newArray(int size) {
                    return new BluetoothGattDatabase[size];
                }
            };

    /**
     * Builder for {@link BluetoothGattDatabase}.
     *
     * <p>Allows inserting elements to the database.
     */
    @Hide
    @SystemApi
    @SuppressLint("MissingGetterMatchingBuilder")
    @FlaggedApi(Flags.FLAG_PRELOAD_GATT_DATABASE)
    public static final class Builder {
        private final List<BluetoothGattDbElement> mElements = new ArrayList<>();

        /** Creates a new Builder. */
        @Hide
        @SystemApi
        public Builder() {}

        /**
         * Adds a primary service to the database.
         *
         * @param uuid The UUID of the primary service.
         * @param handle The handle of the service.
         * @param endHandle The end handle of the service.
         * @return This builder.
         */
        @Hide
        @SystemApi
        @SuppressLint("MissingGetterMatchingBuilder")
        @NonNull
        @RequiresNoPermission
        public Builder addPrimaryService(@NonNull UUID uuid, int handle, int endHandle) {
            Objects.requireNonNull(uuid);
            mElements.add(BluetoothGattDbElement.createPrimaryService(uuid, handle, endHandle));
            return this;
        }

        /**
         * Adds a secondary service to the database.
         *
         * @param uuid The UUID of the secondary service.
         * @param handle The handle of the service.
         * @param endHandle The end handle of the service.
         * @return This builder.
         */
        @Hide
        @SystemApi
        @SuppressLint("MissingGetterMatchingBuilder")
        @NonNull
        @RequiresNoPermission
        public Builder addSecondaryService(@NonNull UUID uuid, int handle, int endHandle) {
            Objects.requireNonNull(uuid);
            mElements.add(BluetoothGattDbElement.createSecondaryService(uuid, handle, endHandle));
            return this;
        }

        /**
         * Adds an included service declaration to the database.
         *
         * <p>An included service is an attribute within a service that references another service
         * (the target service).
         *
         * @param uuid The UUID of the target service being included.
         * @param handle The attribute handle of this "Include Declaration" itself.
         * @param startHandle The start handle of the target service being included.
         * @param endHandle The end handle of the target service being included.
         * @return This builder.
         */
        @Hide
        @SystemApi
        @SuppressLint("MissingGetterMatchingBuilder")
        @NonNull
        @RequiresNoPermission
        public Builder addIncludedService(
                @NonNull UUID uuid, int handle, int startHandle, int endHandle) {
            Objects.requireNonNull(uuid);
            mElements.add(
                    BluetoothGattDbElement.createIncludedService(
                            handle, startHandle, endHandle, uuid));
            return this;
        }

        /**
         * Adds a characteristic to the database.
         *
         * @param uuid The UUID of the characteristic.
         * @param declarationHandle The handle of the characteristic declaration.
         * @param valueHandle The handle of the characteristic value.
         * @param properties The properties of the characteristic.
         * @return This builder.
         */
        @Hide
        @SystemApi
        @SuppressLint("MissingGetterMatchingBuilder")
        @NonNull
        @RequiresNoPermission
        public Builder addCharacteristic(
                @NonNull UUID uuid, int declarationHandle, int valueHandle, int properties) {
            Objects.requireNonNull(uuid);
            mElements.add(
                    BluetoothGattDbElement.createCharacteristic(
                            declarationHandle, valueHandle, uuid, properties));
            return this;
        }

        /**
         * Adds a descriptor to the database.
         *
         * @param uuid The UUID of the descriptor.
         * @param handle The handle of the descriptor.
         * @return This builder.
         */
        @Hide
        @SystemApi
        @SuppressLint("MissingGetterMatchingBuilder")
        @NonNull
        @RequiresNoPermission
        public Builder addDescriptor(@NonNull UUID uuid, int handle) {
            Objects.requireNonNull(uuid);
            mElements.add(BluetoothGattDbElement.createDescriptor(handle, uuid));
            return this;
        }

        /**
         * Adds a descriptor to the database with extended properties.
         *
         * @param uuid The UUID of the descriptor.
         * @param handle The handle of the descriptor.
         * @param extendedProperties The extended properties value (for 0x2900).
         * @return This builder.
         */
        @Hide
        @SystemApi
        @SuppressLint("MissingGetterMatchingBuilder")
        @NonNull
        @RequiresNoPermission
        public Builder addDescriptor(@NonNull UUID uuid, int handle, int extendedProperties) {
            Objects.requireNonNull(uuid);
            mElements.add(
                    BluetoothGattDbElement.createDescriptor(handle, uuid, extendedProperties));
            return this;
        }

        /**
         * Builds the {@link BluetoothGattDatabase}.
         *
         * @return the constructed database.
         * @throws IllegalArgumentException if the database structure is invalid.
         */
        @Hide
        @SystemApi
        @NonNull
        @RequiresNoPermission
        public BluetoothGattDatabase build() {
            if (mElements.isEmpty()) {
                throw new IllegalArgumentException("GATT database must not be empty");
            }

            BluetoothGattDbElement first = mElements.get(0);
            if (first.getType() != BluetoothGattDbElement.TYPE_PRIMARY_SERVICE
                    && first.getType() != BluetoothGattDbElement.TYPE_SECONDARY_SERVICE) {
                throw new IllegalArgumentException("First element must be a service");
            }

            int lastHandle = 0;
            for (BluetoothGattDbElement el : mElements) {
                int startHandle = el.getStartHandle();
                int attrHandle = el.getAttributeHandle();
                int endHandle = el.getEndHandle();

                int lowestHandle =
                        (el.getType() == BluetoothGattDbElement.TYPE_CHARACTERISTIC)
                                ? startHandle
                                : attrHandle;

                if (lowestHandle <= lastHandle) {
                    throw new IllegalArgumentException(
                            "Handles must be strictly increasing. "
                                    + "Got "
                                    + lowestHandle
                                    + ", expected > "
                                    + lastHandle);
                }

                if (el.getType() == BluetoothGattDbElement.TYPE_PRIMARY_SERVICE
                        || el.getType() == BluetoothGattDbElement.TYPE_SECONDARY_SERVICE) {
                    if (endHandle < startHandle) {
                        throw new IllegalArgumentException(
                                "Invalid service handle range: ["
                                        + startHandle
                                        + ", "
                                        + endHandle
                                        + "]");
                    }
                }

                lastHandle = attrHandle;
            }

            return new BluetoothGattDatabase(new ArrayList<>(mElements));
        }
    }
}
