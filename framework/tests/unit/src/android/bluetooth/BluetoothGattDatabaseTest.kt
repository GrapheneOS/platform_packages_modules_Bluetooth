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
import com.google.common.truth.Truth.assertThat
import java.util.UUID
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.JUnit4

/** Test cases for [BluetoothGattDatabase]. */
@RunWith(JUnit4::class)
class BluetoothGattDatabaseTest {

    private val SERVICE_UUID = UUID.randomUUID()
    private val CHAR_UUID = UUID.randomUUID()
    private val DESC_UUID = UUID.randomUUID()

    @Test
    fun testBuilder_simple() {
        val db =
            BluetoothGattDatabase.Builder()
                .addPrimaryService(SERVICE_UUID, 0x0001, 0x000F)
                .addCharacteristic(CHAR_UUID, 0x0002, 0x0003, 0x02)
                .addDescriptor(DESC_UUID, 0x0004)
                .build()

        val elements = db.getElements()
        assertThat(elements).hasSize(3)

        assertThat(elements[0].getType()).isEqualTo(BluetoothGattDbElement.TYPE_PRIMARY_SERVICE)
        assertThat(elements[0].getUuid()).isEqualTo(SERVICE_UUID)
        assertThat(elements[0].getStartHandle()).isEqualTo(0x0001)
        assertThat(elements[0].getEndHandle()).isEqualTo(0x000F)

        assertThat(elements[1].getType()).isEqualTo(BluetoothGattDbElement.TYPE_CHARACTERISTIC)
        assertThat(elements[1].getUuid()).isEqualTo(CHAR_UUID)
        assertThat(elements[1].getStartHandle()).isEqualTo(0x0002)
        assertThat(elements[1].getAttributeHandle()).isEqualTo(0x0003)

        assertThat(elements[2].getType()).isEqualTo(BluetoothGattDbElement.TYPE_DESCRIPTOR)
        assertThat(elements[2].getUuid()).isEqualTo(DESC_UUID)
        assertThat(elements[2].getAttributeHandle()).isEqualTo(0x0004)
    }

    @Test
    fun testBuilder_extendedProperties() {
        val db =
            BluetoothGattDatabase.Builder()
                .addPrimaryService(SERVICE_UUID, 0x0001, 0x0005)
                .addCharacteristic(CHAR_UUID, 0x0002, 0x0003, 0x02)
                .addDescriptor(
                    UUID.fromString("00002900-0000-1000-8000-00805f9b34fb"),
                    0x0004,
                    0x0001,
                )
                .build()

        val elements = db.getElements()
        assertThat(elements).hasSize(3)
        assertThat(elements[2].getExtendedProperties()).isEqualTo(0x0001)
    }

    @Test
    fun testBuilder_invalid_empty() {
        try {
            BluetoothGattDatabase.Builder().build()
            throw AssertionError("Should have thrown IllegalArgumentException")
        } catch (e: IllegalArgumentException) {
            assertThat(e.message).contains("must not be empty")
        }
    }

    @Test
    fun testBuilder_invalid_notStartingWithService() {
        try {
            BluetoothGattDatabase.Builder().addDescriptor(DESC_UUID, 0x0001).build()
            throw AssertionError("Should have thrown IllegalArgumentException")
        } catch (e: IllegalArgumentException) {
            assertThat(e.message).contains("First element must be a service")
        }
    }

    @Test
    fun testBuilder_invalid_nonIncreasingHandles() {
        try {
            BluetoothGattDatabase.Builder()
                .addPrimaryService(SERVICE_UUID, 0x0010, 0x0020)
                .addCharacteristic(CHAR_UUID, 0x0005, 0x0006, 0x02)
                .build()
            throw AssertionError("Should have thrown IllegalArgumentException")
        } catch (e: IllegalArgumentException) {
            assertThat(e.message).contains("Handles must be strictly increasing")
        }
    }

    @Test
    fun testBuilder_invalid_serviceHandleRange() {
        try {
            BluetoothGattDatabase.Builder().addPrimaryService(SERVICE_UUID, 0x0010, 0x0005).build()
            throw AssertionError("Should have thrown IllegalArgumentException")
        } catch (e: IllegalArgumentException) {
            assertThat(e.message).contains("Invalid service handle range")
        }
    }

    @Test
    fun testGetElements_isUnmodifiable() {
        val db =
            BluetoothGattDatabase.Builder().addPrimaryService(SERVICE_UUID, 0x0001, 0x0001).build()

        val elements = db.getElements()
        try {
            (elements as MutableList<BluetoothGattDbElement>).clear()
            throw AssertionError("Should have thrown UnsupportedOperationException")
        } catch (e: UnsupportedOperationException) {
            // Success
        }
    }

    @Test
    fun testParcelable() {
        val db =
            BluetoothGattDatabase.Builder()
                .addPrimaryService(SERVICE_UUID, 0x0001, 0x0005)
                .addCharacteristic(CHAR_UUID, 0x0002, 0x0003, 0x02)
                .addDescriptor(DESC_UUID, 0x0004)
                .build()

        val parcel = Parcel.obtain()
        db.writeToParcel(parcel, 0)
        parcel.setDataPosition(0)
        val dbOut = BluetoothGattDatabase.CREATOR.createFromParcel(parcel)
        parcel.recycle()

        assertThat(dbOut.getElements()).hasSize(3)
        assertThat(dbOut.getElements()[0].getUuid()).isEqualTo(SERVICE_UUID)
        assertThat(dbOut.getElements()[1].getAttributeHandle()).isEqualTo(0x0003)
    }

    @Test
    fun testCallback() {
        val callback =
            object : BluetoothGattDatabaseCallback {
                override fun onGattDatabasePreloaded(hash: ByteArray) {}

                override fun onError(status: Int) {}
            }
        callback.onGattDatabasePreloaded(ByteArray(16))
        callback.onError(0)
    }
}
