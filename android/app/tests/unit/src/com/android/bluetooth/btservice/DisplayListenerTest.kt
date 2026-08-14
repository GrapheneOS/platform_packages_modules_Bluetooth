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

package com.android.bluetooth.btservice

import android.hardware.display.DisplayManager
import android.os.Handler
import android.os.PowerManager
import android.platform.test.annotations.DisableFlags
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import android.view.Display
import androidx.test.filters.SmallTest
import com.android.bluetooth.TestLooper
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.le_scan.ScanController
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import java.util.Optional
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.Mockito.anyBoolean
import org.mockito.Mockito.doAnswer
import org.mockito.Mockito.doReturn
import org.mockito.Mockito.eq
import org.mockito.Mockito.inOrder
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.whenever

@SmallTest
@RunWith(BluetoothTestRunner::class)
class DisplayListenerTest {
    @get:Rule val mockitoRule = MockitoRule()
    @get:Rule val setFlagsRule = SetFlagsRule()

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var profileManager: ProfileManager
    @Mock private lateinit var displayManager: DisplayManager
    @Mock private lateinit var powerManager: PowerManager
    @Mock private lateinit var scanController: ScanController
    @Mock private lateinit var adapterSuspend: AdapterSuspend
    @Mock private lateinit var display: Display

    private lateinit var testLooper: TestLooper
    private lateinit var displayListener: DisplayListener

    @Before
    fun setUp() {
        doReturn(displayManager)
            .whenever(adapterService)
            .getSystemService(DisplayManager::class.java)
        doReturn(profileManager).whenever(adapterService).profileManager
        doReturn(scanController).whenever(profileManager).scanController
        doReturn(Optional.of(adapterSuspend)).whenever(adapterService).adapterSuspend

        // Mock scanController.post to run the block immediately
        doAnswer { invocation ->
                val cmd = invocation.getArgument<ScanController.() -> Unit>(0)
                scanController.cmd()
                null
            }
            .whenever(scanController)
            .post(any<ScanController.() -> Unit>())

        testLooper = TestLooper()
        displayListener = DisplayListener(adapterService, testLooper.looper, powerManager)
    }

    private fun setScreenState(isOn: Boolean) {
        val displayState = if (isOn) Display.STATE_ON else Display.STATE_OFF
        doReturn(displayState).whenever(display).state
        doReturn(arrayOf(display)).whenever(displayManager).displays
    }

    private fun setInteractive(isInteractive: Boolean) {
        doReturn(isInteractive).whenever(powerManager).isInteractive
    }

    @Test
    fun testInitAndClose() {
        verify(displayManager).registerDisplayListener(eq(displayListener), any<Handler>())

        displayListener.close()
        verify(displayManager).unregisterDisplayListener(displayListener)
    }

    @Test
    fun testOnDisplayChanged_screenOn_nonInteractive() {
        setScreenState(true)
        setInteractive(false)

        displayListener.onDisplayChanged(DISPLAY_ID_1)

        verify(scanController).onDisplayChanged(true)
        verify(adapterSuspend, never()).onDisplayChanged(anyBoolean())
    }

    @Test
    @DisableFlags(Flags.FLAG_FIX_SCAN_ORDER_ON_RESUME)
    fun testOnDisplayChanged_flagDisabled_screenOn_interactive() {
        setScreenState(true)
        setInteractive(true)

        displayListener.onDisplayChanged(DISPLAY_ID_1)

        verify(scanController).onDisplayChanged(true)
        verify(adapterSuspend).onDisplayChanged(true)
    }

    @Test
    @DisableFlags(Flags.FLAG_FIX_SCAN_ORDER_ON_RESUME)
    fun testOnDisplayChanged_flagDisabled_screenOff_nonInteractive() {
        setScreenState(false)
        setInteractive(false)

        displayListener.onDisplayChanged(DISPLAY_ID_1)

        verify(scanController).onDisplayChanged(false)
        verify(adapterSuspend).onDisplayChanged(false)
    }

    @Test
    @EnableFlags(Flags.FLAG_FIX_SCAN_ORDER_ON_RESUME)
    fun testOnDisplayChanged_flagEnabled_screenOn_interactive() {
        setScreenState(true)
        setInteractive(true)

        displayListener.onDisplayChanged(DISPLAY_ID_1)

        // Order: adapterSuspend then scanController
        val inOrder = inOrder(adapterSuspend, scanController)
        inOrder.verify(adapterSuspend).onDisplayChanged(true)
        inOrder.verify(scanController).onDisplayChanged(true)
    }

    @Test
    @EnableFlags(Flags.FLAG_FIX_SCAN_ORDER_ON_RESUME)
    fun testOnDisplayChanged_flagEnabled_screenOff_nonInteractive() {
        setScreenState(false)
        setInteractive(false)

        displayListener.onDisplayChanged(DISPLAY_ID_1)

        // Order: scanController then adapterSuspend
        val inOrder = inOrder(adapterSuspend, scanController)
        inOrder.verify(scanController).onDisplayChanged(false)
        inOrder.verify(adapterSuspend).onDisplayChanged(false)
    }

    companion object {
        private const val DISPLAY_ID_1 = 1
    }
}
