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

package android.bluetooth;

import static android.bluetooth.BluetoothDevice.Transport;

import android.annotation.FlaggedApi;
import android.annotation.Hide;
import android.annotation.NonNull;
import android.annotation.Nullable;
import android.annotation.RequiresNoPermission;
import android.os.Parcel;
import android.os.Parcelable;

import com.android.bluetooth.flags.Flags;

/**
 * Defines parameters for creating BluetoothGatt connection.
 *
 * <p>Used with {@link BluetoothDevice#connectGatt} to create a Gatt client connection.
 *
 * <p>{@link BluetoothDevice#connectGatt} ensures It applies the Gatt settings passed as part of
 * {@link BluetoothGattConnectionSettings}
 *
 * @see BluetoothDevice#connectGatt
 */
@FlaggedApi(Flags.FLAG_GATT_CONN_SETTINGS)
public final class BluetoothGattConnectionSettings {
    /** Internal representation of the BluetoothGattConnectionSettings parameters. */
    private final InnerParcel mParcel;

    /** Returns true if auto connection enabled or false otherwise. */
    @RequiresNoPermission
    public boolean isAutoConnectEnabled() {
        return !mParcel.isDirectConnection();
    }

    /** Returns if the GATT connection is opportunistic or not. */
    @RequiresNoPermission
    public boolean isOpportunisticEnabled() {
        return mParcel.isOpportunistic();
    }

    /** Returns the transport to be used for GATT connection. */
    @RequiresNoPermission
    public @Transport int getTransport() {
        return mParcel.getTransport();
    }

    /**
     * Returns true if the automatic MTU exchange is enabled for this connection or false otherwise.
     */
    @RequiresNoPermission
    public boolean isAutomaticMtuEnabled() {
        return mParcel.isAutoMtuEnabled();
    }

    /**
     * Returns a {@link String} that describes each BluetoothGattConnectionSettings parameter
     * current value.
     */
    @Override
    public String toString() {
        StringBuilder builder = new StringBuilder("BluetoothGattConnectionSettings{");
        builder.append(", IsAutoConnectEnabled=")
                .append(isAutoConnectEnabled())
                .append(", IsOpportunisticEnabled=")
                .append(isOpportunisticEnabled())
                .append(", Transport=")
                .append(getTransport())
                .append(", AutomaticMtuEnabled=")
                .append(isAutomaticMtuEnabled())
                .append("}");
        return builder.toString();
    }

    private BluetoothGattConnectionSettings(InnerParcel parcel) {
        mParcel = parcel;
    }

    /**
     * Get the underlying parcel for this settings.
     *
     * @return The parcel for this settings.
     */
    @Hide
    @RequiresNoPermission
    public InnerParcel getParcel() {
        return mParcel;
    }

    /**
     * @return the {@link BluetoothGattConnectionSettings} associated with this parcel
     */
    @Hide
    @RequiresNoPermission
    public static @Nullable BluetoothGattConnectionSettings fromParcel(InnerParcel parcel) {
        if (parcel == null) {
            return null;
        }
        return new BluetoothGattConnectionSettings(parcel);
    }

    /** Builder for {@link BluetoothGattConnectionSettings}. */
    public static final class Builder {
        private final InnerParcel mParcel = new InnerParcel();

        /** Creates a new Builder for {@link BluetoothGattConnectionSettings}. */
        public Builder() {}

        /**
         * Setting this to true will enable the automatic connection to remote device when It is
         * available. Setting it to False would trigger direct connect to remote device
         *
         * @param autoConnectEnabled true if auto connection is enabled, false otherwise.
         * @return This builder.
         */
        @NonNull
        @RequiresNoPermission
        public Builder setAutoConnectEnabled(boolean autoConnectEnabled) {
            mParcel.mIsDirectConnection = !autoConnectEnabled;
            return this;
        }

        /**
         * Sets whether this GATT client is opportunistic. An opportunistic GATT client does not
         * hold a GATT connection. It automatically disconnects when no other GATT connections are
         * active for the remote device
         *
         * @param opportunisticEnabled true if this connection is opportunistic, false otherwise.
         * @return This builder.
         */
        @NonNull
        @RequiresNoPermission
        public Builder setOpportunisticEnabled(boolean opportunisticEnabled) {
            mParcel.mOpportunistic = opportunisticEnabled;
            return this;
        }

        /**
         * Sets the transport for this Gatt settings. preferred transport for GATT connections to
         * remote dual-mode devices.
         *
         * @return This builder.
         */
        @NonNull
        @RequiresNoPermission
        public Builder setTransport(@Transport int transport) {
            mParcel.mTransport = transport;
            return this;
        }

        /**
         * Sets if the MTU (Maximum Transmission Unit) needs to be negotiated for given connection
         * or not. This is set to true by default so that MTU exchange happens after the connection.
         * Applications have to set it to false to disable the automatic negotiation. Setting this
         * to false does not prevent MTU negotiation if a client explicitly requests it using {@link
         * BluetoothGatt#requestMtu} or if it's triggered internally by other profiles.
         *
         * @param automaticMtuEnabled true if Default MTU setting needs to be applied on this
         *     connection, false otherwise.
         * @return This builder.
         */
        @NonNull
        @RequiresNoPermission
        public Builder setAutomaticMtuEnabled(boolean automaticMtuEnabled) {
            mParcel.mAutoMtuEnabled = automaticMtuEnabled;
            return this;
        }

        /**
         * Builds a {@link BluetoothGattConnectionSettings} object.
         *
         * @return A new {@link BluetoothGattConnectionSettings} object with the configured
         *     parameters.
         * @throws IllegalArgumentException on invalid parameters
         */
        @NonNull
        @RequiresNoPermission
        public BluetoothGattConnectionSettings build() {
            return new BluetoothGattConnectionSettings(mParcel);
        }
    }

    @Hide
    public static final class InnerParcel implements Parcelable {
        boolean mIsDirectConnection = true;
        int mTransport = BluetoothDevice.TRANSPORT_LE;
        boolean mOpportunistic = false;
        boolean mAutoMtuEnabled = true;

        InnerParcel() {}

        public InnerParcel(@NonNull Parcel in) {
            this(in.readBoolean(), in.readInt(), in.readBoolean(), in.readBoolean());
        }

        public InnerParcel(
                boolean isDirectConnection,
                int transport,
                boolean opportunistic,
                boolean autoMtuEnabled) {
            mIsDirectConnection = isDirectConnection;
            mTransport = transport;
            mOpportunistic = opportunistic;
            mAutoMtuEnabled = autoMtuEnabled;
        }

        public InnerParcel(BluetoothGattConnectionSettings gattConectionSettings) {
            this(
                    !gattConectionSettings.isAutoConnectEnabled(),
                    gattConectionSettings.getTransport(),
                    gattConectionSettings.isOpportunisticEnabled(),
                    gattConectionSettings.isAutomaticMtuEnabled());
        }

        @RequiresNoPermission
        public boolean isDirectConnection() {
            return mIsDirectConnection;
        }

        @RequiresNoPermission
        public int getTransport() {
            return mTransport;
        }

        @RequiresNoPermission
        public boolean isOpportunistic() {
            return mOpportunistic;
        }

        @RequiresNoPermission
        public boolean isAutoMtuEnabled() {
            return mAutoMtuEnabled;
        }

        @Override
        public int describeContents() {
            return 0;
        }

        @Override
        public void writeToParcel(@NonNull Parcel out, int flags) {
            out.writeBoolean(mIsDirectConnection);
            out.writeInt(mTransport);
            out.writeBoolean(mOpportunistic);
            out.writeBoolean(mAutoMtuEnabled);
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (o == null || getClass() != o.getClass()) return false;
            InnerParcel that = (InnerParcel) o;
            return mIsDirectConnection == that.mIsDirectConnection
                    && mTransport == that.mTransport
                    && mOpportunistic == that.mOpportunistic
                    && mAutoMtuEnabled == that.mAutoMtuEnabled;
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(
                    mIsDirectConnection, mTransport, mOpportunistic, mAutoMtuEnabled);
        }

        public static final @NonNull Parcelable.Creator<InnerParcel> CREATOR =
                new Creator<InnerParcel>() {
                    @Override
                    public InnerParcel createFromParcel(Parcel in) {
                        return new InnerParcel(in);
                    }

                    @Override
                    public InnerParcel[] newArray(int size) {
                        return new InnerParcel[size];
                    }
                };
    }
}
