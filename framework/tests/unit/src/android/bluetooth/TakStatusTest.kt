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

package android.bluetooth

import android.os.Parcel
import android.os.ParcelUuid
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import com.android.bluetooth.flags.Flags
import com.google.common.truth.Truth.assertThat
import java.util.UUID
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.JUnit4

@RunWith(JUnit4::class)
class TakStatusTest {
    @get:Rule val setFlagsRule = SetFlagsRule()

    @Test
    @EnableFlags(Flags.FLAG_ENCRYPTION_USING_TRANSIENT_APPLICATION_KEY)
    fun testTakStatus_valueObject() {
        val uuid1 = ParcelUuid(UUID.randomUUID())
        val status1 = TakStatus(uuid1, BluetoothDevice.TAK_STATE_NONE, BluetoothStatusCodes.SUCCESS)

        assertThat(status1.uuid).isEqualTo(uuid1)
        assertThat(status1.state).isEqualTo(BluetoothDevice.TAK_STATE_NONE)
        assertThat(status1.statusCode).isEqualTo(BluetoothStatusCodes.SUCCESS)

        val status2 = TakStatus(uuid1, BluetoothDevice.TAK_STATE_NONE, BluetoothStatusCodes.SUCCESS)
        assertThat(status1 == status2).isTrue()
        assertThat(status1.hashCode()).isEqualTo(status2.hashCode())
        assertThat(status1.toString()).contains(uuid1.toString())

        val uuid2 = ParcelUuid(UUID.randomUUID())
        val status3 =
            TakStatus(uuid2, BluetoothDevice.TAK_STATE_ENCRYPTING, BluetoothStatusCodes.SUCCESS)
        assertThat(status1 == status3).isFalse()
    }

    @Test
    @EnableFlags(Flags.FLAG_ENCRYPTION_USING_TRANSIENT_APPLICATION_KEY)
    fun testTakStatus_InnerParcel_serialization() {
        val uuid = ParcelUuid(UUID.randomUUID())
        val innerParcel =
            TakStatus.InnerParcel(
                uuid,
                BluetoothDevice.TAK_STATE_NONE,
                BluetoothStatusCodes.SUCCESS,
            )

        val parcel = Parcel.obtain()
        innerParcel.writeToParcel(parcel, 0)
        parcel.setDataPosition(0)

        // Read and assert that values were written correctly in order
        assertThat(parcel.readTypedObject(ParcelUuid.CREATOR)).isEqualTo(uuid)
        assertThat(parcel.readInt()).isEqualTo(BluetoothDevice.TAK_STATE_NONE)
        assertThat(parcel.readInt()).isEqualTo(BluetoothStatusCodes.SUCCESS)
        parcel.recycle()
    }

    @Test
    @EnableFlags(Flags.FLAG_ENCRYPTION_USING_TRANSIENT_APPLICATION_KEY)
    fun testTakStatus_InnerParcel_deserialization() {
        val uuid = ParcelUuid(UUID.randomUUID())
        val parcel = Parcel.obtain()
        parcel.writeTypedObject(uuid, 0)
        parcel.writeInt(BluetoothDevice.TAK_STATE_ENCRYPTING)
        parcel.writeInt(BluetoothStatusCodes.SUCCESS)
        parcel.setDataPosition(0)

        val deserialized = TakStatus.InnerParcel.CREATOR.createFromParcel(parcel)
        assertThat(deserialized.describeContents()).isEqualTo(0)
        assertThat(TakStatus.InnerParcel.CREATOR.newArray(10).size).isEqualTo(10)
        parcel.recycle()

        // Verify deserialized data writes exactly back to a second parcel
        val secondParcel = Parcel.obtain()
        deserialized.writeToParcel(secondParcel, 0)
        secondParcel.setDataPosition(0)
        assertThat(secondParcel.readTypedObject(ParcelUuid.CREATOR)).isEqualTo(uuid)
        assertThat(secondParcel.readInt()).isEqualTo(BluetoothDevice.TAK_STATE_ENCRYPTING)
        assertThat(secondParcel.readInt()).isEqualTo(BluetoothStatusCodes.SUCCESS)
        secondParcel.recycle()
    }
}
