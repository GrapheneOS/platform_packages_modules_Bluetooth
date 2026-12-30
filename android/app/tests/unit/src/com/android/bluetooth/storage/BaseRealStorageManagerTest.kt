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

package com.android.bluetooth.storage

import android.content.pm.ApplicationInfo
import com.android.bluetooth.btservice.AdapterService
import java.io.File
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyString
import org.mockito.Mock
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.spy
import org.mockito.kotlin.whenever

/* Convenient method to setup the environment to use the real storage in unit test */
@kotlinx.coroutines.ExperimentalCoroutinesApi
abstract class BaseRealStorageManagerTest {
    @get:Rule val tempFolder = TemporaryFolder()

    @Mock protected lateinit var adapterService: AdapterService
    @JvmField protected var mAdapterService: AdapterService? = null // Used by older Java tests

    protected val testDispatcher = UnconfinedTestDispatcher() // execute coroutines eagerly

    protected lateinit var storage: BluetoothStorageManager
    @JvmField protected var mStorage: BluetoothStorageManager? = null // Used by older Java tests

    @Before
    fun setUpRealStorage() {
        mAdapterService = adapterService

        val mockApplicationInfo = ApplicationInfo()
        doReturn(mockApplicationInfo).whenever(adapterService).applicationInfo
        doReturn(tempFolder.root).whenever(adapterService).filesDir
        doAnswer { invocation -> File(tempFolder.root, invocation.getArgument<String>(0)) }
            .whenever(adapterService)
            .getDatabasePath(anyString())
        doReturn(adapterService).whenever(adapterService).createDeviceProtectedStorageContext()
        doReturn(true).whenever(adapterService).isAutoConnectAllowed(any())

        storage = spy(BluetoothStorageManager(adapterService, testDispatcher))
        mStorage = storage
    }

    @After
    fun tearDownRealStorage() {
        storage.cleanup()
    }
}
