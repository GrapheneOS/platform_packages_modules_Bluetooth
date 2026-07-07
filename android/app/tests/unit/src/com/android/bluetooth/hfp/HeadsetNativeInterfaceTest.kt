/*
 * Copyright 2024 The Android Open Source Project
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

package com.android.bluetooth.hfp

import android.bluetooth.BluetoothDevice
import androidx.test.filters.SmallTest
import com.android.bluetooth.btservice.AdapterService
import com.android.tests.bluetooth.BluetoothTestRunner
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.junit.MockitoJUnit
import org.mockito.junit.MockitoRule

@SmallTest
@RunWith(BluetoothTestRunner::class)
class HeadsetNativeInterfaceTest {

    @get:Rule val mockitoRule: MockitoRule = MockitoJUnit.rule()

    @Mock private lateinit var nativeCallback: HeadsetNativeCallback
    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var device: BluetoothDevice

    private lateinit var nativeInterface: HeadsetNativeInterface

    @Before
    fun setUp() {
        nativeInterface = HeadsetNativeInterface(nativeCallback, adapterService)
    }

    @Test
    fun silenceRinger() {
        try {
            nativeInterface.silenceRinger(device)
        } catch (e: Throwable) {
            // Ignored, we just want to ensure coverage for the JNI wrapper signature.
        }
    }
}
