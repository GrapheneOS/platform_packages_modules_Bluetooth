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
import android.annotation.Nullable;
import android.annotation.RequiresNoPermission;
import android.annotation.SystemApi;
import android.bluetooth.BluetoothDevice.TakState;
import android.bluetooth.BluetoothDevice.TakStatusCode;
import android.os.Parcel;
import android.os.ParcelUuid;
import android.os.Parcelable;

import com.android.bluetooth.flags.Flags;

import com.android.internal.annotations.VisibleForTesting;
import java.util.Objects;

/**
 * Represents the status of a TAK session.
 *
 * <p>This class holds the status of a Tak session associated with a {@link BluetoothDevice}. It
 * contains the UUID of the session, the state of the session, and the status code associated with
 * the state.
 */
@Hide
@SystemApi
@FlaggedApi(Flags.FLAG_ENCRYPTION_USING_TRANSIENT_APPLICATION_KEY)
public final class TakStatus {
    private final InnerParcel mParcel;

    public TakStatus(@NonNull ParcelUuid uuid, @TakState int state, @TakStatusCode int statusCode) {
        mParcel = new InnerParcel(uuid, state, statusCode);
    }

    private TakStatus(InnerParcel p) {
        mParcel = p;
    }

    @Hide
    @RequiresNoPermission
    public InnerParcel getParcel() {
        return mParcel;
    }

    /**
     * @return the {@link TakStatus} associated with this parcel
     */
    @Hide
    @RequiresNoPermission
    public static @Nullable TakStatus fromParcel(InnerParcel parcel) {
        if (parcel == null) {
            return null;
        }
        return new TakStatus(parcel);
    }

    /**
     * @return the TAK UUID
     */
    @RequiresNoPermission
    public @NonNull ParcelUuid getUuid() {
        return mParcel.mUuid;
    }

    /**
     * @return the TAK state
     */
    @RequiresNoPermission
    public @TakState int getState() {
        return mParcel.mState;
    }

    /**
     * @return the status code
     */
    @RequiresNoPermission
    public @TakStatusCode int getStatusCode() {
        return mParcel.mStatusCode;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof TakStatus that)) return false;
        return mParcel.mState == that.mParcel.mState
                && mParcel.mStatusCode == that.mParcel.mStatusCode
                && Objects.equals(mParcel.mUuid, that.mParcel.mUuid);
    }

    @Override
    public int hashCode() {
        return Objects.hash(mParcel.mUuid, mParcel.mState, mParcel.mStatusCode);
    }

    @Override
    public String toString() {
        return "TakStatus{"
                + "mUuid="
                + mParcel.mUuid
                + ", mState="
                + mParcel.mState
                + ", mStatusCode="
                + mParcel.mStatusCode
                + '}';
    }

    @Hide
    public static final class InnerParcel implements Parcelable {
        private final ParcelUuid mUuid;
        private final int mState;
        private final int mStatusCode;

        private InnerParcel(@NonNull Parcel in) {
            this(in.readTypedObject(ParcelUuid.CREATOR), in.readInt(), in.readInt());
        }

        public InnerParcel(ParcelUuid uuid, int state, int statusCode) {
            mUuid = uuid;
            mState = state;
            mStatusCode = statusCode;
        }

        @Override
        public void writeToParcel(@NonNull Parcel out, int flags) {
            out.writeTypedObject(mUuid, flags);
            out.writeInt(mState);
            out.writeInt(mStatusCode);
        }

        @Override
        public int describeContents() {
            return 0;
        }

        /** {@link Parcelable.Creator} interface implementation. */
        public static final @NonNull Parcelable.Creator<InnerParcel> CREATOR =
                new Parcelable.Creator<InnerParcel>() {
                    public @NonNull InnerParcel createFromParcel(Parcel in) {
                        return new InnerParcel(in);
                    }

                    public @NonNull InnerParcel[] newArray(int size) {
                        return new InnerParcel[size];
                    }
                };
    }
}
