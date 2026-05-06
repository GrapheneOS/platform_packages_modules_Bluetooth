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

package com.android.bluetooth.auracast

import android.app.NotificationManager
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothLeBroadcastMetadata
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SmallTest
import com.android.bluetooth.TestLooper
import com.android.bluetooth.auracast.AuracastDiscoveryManager.Companion.ACTION_BLUETOOTH_AUDIO_STREAMS_SETTINGS
import com.android.bluetooth.auracast.AuracastDiscoveryManager.Companion.SETTINGS_PACKAGE
import com.android.bluetooth.bass_client.BassClientService
import com.android.bluetooth.bass_client.BassClientService.BassClientScanCallback
import com.android.bluetooth.mockGetSystemService
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.mock
import org.mockito.kotlin.times
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever

@SmallTest
@RunWith(AndroidJUnit4::class)
class AuracastDiscoveryManagerTest {
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var mockBassClientService: BassClientService
    @Mock private lateinit var mockContext: Context
    @Mock private lateinit var mockNotificationManager: NotificationManager

    private lateinit var looper: TestLooper
    private lateinit var manager: AuracastDiscoveryManager

    @Before
    fun setUp() {
        mockContext.mockGetSystemService(mockNotificationManager)
        doReturn("com.android.bluetooth").whenever(mockContext).packageName
        doReturn("MockString").whenever(mockContext).getString(any<Int>())

        looper = TestLooper()
        manager = AuracastDiscoveryManager(mockContext, mockBassClientService, looper.looper)
    }

    @After
    fun tearDown() {
        manager.stop()
    }

    @Test
    fun start_registersReceiversAndCallbacks() {
        manager.start()

        verify(mockContext, times(2))
            .registerReceiver(any<BroadcastReceiver>(), any<IntentFilter>(), any<Int>())
        verify(mockBassClientService).registerInternalScanCallback(any())
    }

    @Test
    fun stop_unregistersReceiversAndCallbacks() {
        manager.start()
        manager.stop()

        verify(mockContext, times(2)).unregisterReceiver(any<BroadcastReceiver>())
        verify(mockBassClientService).unregisterInternalScanCallback(any())
    }

    @Test
    fun screenUnlocked_startsScan() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())

        val screenStateReceiver = receiverCaptor.allValues[0]

        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        verify(mockBassClientService).startLowPowerSearchingForSources(emptyList())
    }

    @Test
    fun screenOff_stopsScan() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())

        val screenStateReceiver = receiverCaptor.allValues[0]

        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_SCREEN_OFF))

        verify(mockBassClientService).stopSearchingForSources()
    }

    @Test
    fun actionConnectToStream_addAuracastSource() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())

        val actionReceiver = receiverCaptor.allValues[1]

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())

        val scanCallback = callbackCaptor.firstValue

        // Setup mock source found
        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata).broadcastId
        scanCallback.onSourceFound(mockDevice, mockMetadata)

        assertThat(looper.dispatchAll()).isEqualTo(1)

        // Connect action
        val intent = Intent(AuracastDiscoveryManager.ACTION_CONNECT_TO_STREAM)
        intent.putExtra(AuracastDiscoveryManager.EXTRA_BROADCAST_ID, 42)

        actionReceiver.onReceive(mockContext, intent)

        verify(mockBassClientService).addAuracastSource(mockMetadata, null)
        verify(mockNotificationManager).cancel(AuracastUtils.NOTIFICATION_ID)
        verify(mockBassClientService).stopSearchingForSources()
    }

    @Test
    fun actionNotificationTappedConnectDevice_launchesBluetoothSettings() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())

        val actionReceiver = receiverCaptor.allValues[1]

        val intent = Intent(AuracastDiscoveryManager.ACTION_NOTIFICATION_TAPPED_CONNECT_DEVICE)

        actionReceiver.onReceive(mockContext, intent)

        verify(mockNotificationManager).cancel(AuracastUtils.NOTIFICATION_ID)
        verify(mockBassClientService).stopSearchingForSources()

        val launchIntentCaptor = argumentCaptor<Intent>()
        verify(mockContext).startActivity(launchIntentCaptor.capture())

        val launchIntent = launchIntentCaptor.firstValue
        assertThat(launchIntent.action)
            .isEqualTo(android.provider.Settings.ACTION_BLUETOOTH_SETTINGS)
        assertThat(launchIntent.`package`).isEqualTo(SETTINGS_PACKAGE)
    }

    @Test
    fun actionNotificationTappedSettings_launchesSettings() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())

        val actionReceiver = receiverCaptor.allValues[1]

        val intent = Intent(AuracastDiscoveryManager.ACTION_NOTIFICATION_TAPPED_SETTINGS)

        actionReceiver.onReceive(mockContext, intent)

        verify(mockNotificationManager).cancel(AuracastUtils.NOTIFICATION_ID)
        verify(mockBassClientService).stopSearchingForSources()

        val launchIntentCaptor = argumentCaptor<Intent>()
        verify(mockContext).startActivity(launchIntentCaptor.capture())

        val launchIntent = launchIntentCaptor.firstValue
        assertThat(launchIntent.action).isEqualTo(ACTION_BLUETOOTH_AUDIO_STREAMS_SETTINGS)
        assertThat(launchIntent.`package`).isEqualTo(SETTINGS_PACKAGE)
    }

    @Test
    fun actionNotificationDismissed_suppressesFutureNotifications() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())

        val actionReceiver = receiverCaptor.allValues[1]

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())

        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata).broadcastId
        doReturn(false).whenever(mockMetadata).isEncrypted

        // First dismissal
        val dismissIntent = Intent(AuracastDiscoveryManager.ACTION_NOTIFICATION_DISMISSED)
        actionReceiver.onReceive(mockContext, dismissIntent)

        // Second dismissal
        actionReceiver.onReceive(mockContext, dismissIntent)

        // Now trigger onSourceFound
        scanCallback.onSourceFound(mockDevice, mockMetadata)
        assertThat(looper.dispatchAll()).isEqualTo(1)

        // Verify that notify was never called on notification manager
        verify(mockNotificationManager, times(0)).notify(any(), any())
    }
}
