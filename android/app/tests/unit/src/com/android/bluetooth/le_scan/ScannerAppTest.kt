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

package com.android.bluetooth.le_scan

import android.bluetooth.le.IScannerCallback
import android.content.AttributionSource
import android.os.IBinder
import android.os.RemoteException
import com.android.bluetooth.ActionOnDeathRecipient
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.mockito.Mock
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.doThrow
import org.mockito.kotlin.eq
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

class ScannerAppTest {
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var binder: IBinder
    @Mock private lateinit var source: AttributionSource
    @Mock private lateinit var callback: IScannerCallback

    @Before
    fun setUp() {
        doReturn(binder).whenever(callback).asBinder()
    }

    @Test
    fun typeCallback_linkToDeath_invokesActionOnDeath() {
        val typeCallback = ScannerApp.Type.Callback(source, callback)

        var actionInvoked = false
        typeCallback.linkToDeath("TestApp") { actionInvoked = true }

        val recipientCaptor = argumentCaptor<IBinder.DeathRecipient>()
        verify(binder).linkToDeath(recipientCaptor.capture(), eq(0))

        val recipient = recipientCaptor.firstValue as ActionOnDeathRecipient
        assertThat(actionInvoked).isFalse()

        recipient.binderDied()
        assertThat(actionInvoked).isTrue()
    }

    @Test
    fun typeCallback_linkToDeath_remoteException_cleansUp() {
        val typeCallback = ScannerApp.Type.Callback(source, callback)
        // Simulate a crash during linking
        doThrow(RemoteException()).whenever(binder).linkToDeath(any(), any())

        typeCallback.linkToDeath("TestApp") {}

        assertThat(typeCallback.deathRecipient).isNull()
    }

    @Test
    fun typeCallback_unlinkDeathRecipient() {
        val typeCallback = ScannerApp.Type.Callback(source, callback)

        typeCallback.linkToDeath("TestApp") {}
        val recipient = typeCallback.deathRecipient

        typeCallback.unlinkDeathRecipient("TestApp")

        verify(binder).unlinkToDeath(eq(recipient!!), eq(0))
        assertThat(typeCallback.deathRecipient).isNull()
    }
}
