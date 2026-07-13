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

package com.android.bluetooth.gatt

import android.bluetooth.BluetoothGattDbElement

/** Utility object for GATT database operations. */
object GattDbUtils {
    private const val TAG = "GattDbUtils"

    /**
     * Maps a list of [BluetoothGattDbElement] to a list of internal [GattDbElement]. This method
     * also validates that the handles are strictly monotonically increasing.
     *
     * @param elements The list of public GATT database elements.
     * @return A list of internal GATT database elements.
     * @throws IllegalArgumentException if the handle structure is invalid.
     */
    @JvmStatic
    fun toNativeElements(elements: List<BluetoothGattDbElement>): List<GattDbElement> {
        val nativeElements = ArrayList<GattDbElement>(elements.size)
        var expectedNextHandle = 1

        for (el in elements) {
            val attrHandle = el.attributeHandle
            val startHandle = el.startHandle
            val endHandle = el.endHandle

            val lowestHandle =
                if (el.type == BluetoothGattDbElement.TYPE_CHARACTERISTIC) startHandle
                else attrHandle

            // Basic range checks
            if (lowestHandle <= 0 || attrHandle > 0xFFFF) {
                throw IllegalArgumentException(
                    "Invalid handles: lowest=$lowestHandle, attr=$attrHandle"
                )
            }

            // Monotonicity check
            if (lowestHandle < expectedNextHandle) {
                throw IllegalArgumentException(
                    "Handles are not strictly monotonically increasing or overlap. Expected >= $expectedNextHandle but got $lowestHandle"
                )
            }

            val nativeEl = GattDbElement()
            nativeEl.type = el.type
            nativeEl.uuid = el.uuid
            nativeEl.attributeHandle = attrHandle
            nativeEl.startHandle = startHandle
            nativeEl.endHandle = endHandle
            nativeEl.properties = el.properties
            nativeEl.extendedProperties = el.extendedProperties
            nativeEl.permissions = el.permissions
            nativeElements.add(nativeEl)

            // Update expected next handle
            expectedNextHandle = attrHandle + 1
        }

        return nativeElements
    }
}
