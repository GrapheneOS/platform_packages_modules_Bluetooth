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

import android.app.Notification
import android.app.NotificationManager
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothLeBroadcastMetadata
import android.bluetooth.BluetoothManager
import android.content.BroadcastReceiver
import android.content.Intent
import android.content.IntentFilter
import android.media.AudioManager
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import android.service.notification.StatusBarNotification
import androidx.test.espresso.intent.matcher.IntentMatchers.hasAction
import androidx.test.espresso.intent.matcher.IntentMatchers.hasPackage
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SmallTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.bluetooth.BluetoothStatsLog
import com.android.bluetooth.TestLooper
import com.android.bluetooth.auracast.AuracastDiscoveryManager.Companion.ACTION_BLUETOOTH_AUDIO_STREAMS_SETTINGS
import com.android.bluetooth.auracast.AuracastDiscoveryManager.Companion.SETTINGS_PACKAGE
import com.android.bluetooth.bass_client.BassClientService
import com.android.bluetooth.bass_client.BassClientService.BassClientScanCallback
import com.android.bluetooth.btservice.AdapterService
import com.android.bluetooth.flags.Flags
import com.android.bluetooth.intentThat
import com.android.bluetooth.mockGetSystemService
import com.android.bluetooth.storage.BaseRealStorageManagerTest
import com.android.dx.mockito.inline.extended.ExtendedMockito
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import kotlin.time.Duration.Companion.hours
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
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

@EnableFlags(Flags.FLAG_LEAUDIO_AURACAST_ENTRYPOINTS_FEATURE)
@SmallTest
@RunWith(AndroidJUnit4::class)
@kotlinx.coroutines.ExperimentalCoroutinesApi
class AuracastDiscoveryManagerTest : BaseRealStorageManagerTest() {
    @get:Rule val mockitoRule = MockitoRule()
    @get:Rule val setFlagsRule = SetFlagsRule()

    @Mock private lateinit var mockBassClientService: BassClientService
    private lateinit var mockContext: AdapterService
    @Mock private lateinit var mockNotificationManager: NotificationManager
    @Mock private lateinit var mockAudioManager: AudioManager

    private lateinit var looper: TestLooper
    private lateinit var manager: AuracastDiscoveryManager
    private lateinit var testScope: TestScope

    @Before
    fun setUp() {
        mockContext = adapterService
        mockContext.mockGetSystemService(mockNotificationManager)
        mockContext.mockGetSystemService(mockAudioManager)
        doReturn(AudioManager.MODE_NORMAL).whenever(mockAudioManager).mode
        val targetContext = InstrumentationRegistry.getInstrumentation().targetContext
        doReturn(targetContext.packageName).whenever(mockContext).packageName
        doReturn(targetContext.resources).whenever(mockContext).resources
        doReturn(targetContext.applicationInfo).whenever(mockContext).applicationInfo
        doReturn("MockString").whenever(mockContext).getString(any<Int>())
        doReturn("MockMessage").whenever(mockContext).getString(any<Int>(), any())
        doReturn(android.os.UserHandle.SYSTEM).whenever(mockContext).user
        doReturn(mockContext).whenever(mockContext).applicationContext

        testScope = TestScope(UnconfinedTestDispatcher())

        // Mock BluetoothManager and BluetoothAdapter defaulting to having an LE Audio device paired
        val mockBtManager = mock<BluetoothManager>()
        val mockBtAdapter = mock<BluetoothAdapter>()
        mockContext.mockGetSystemService(mockBtManager)
        doReturn(mockBtAdapter).whenever(mockBtManager).adapter

        val mockDevice = mock<BluetoothDevice>()
        doReturn(setOf(mockDevice)).whenever(mockContext).bondedDevices
        doReturn(arrayOf(android.bluetooth.BluetoothUuid.LE_AUDIO)).whenever(mockDevice).uuids

        val defaultTarget =
            BassClientService.AuracastReceiverGroup(listOf(mockDevice), "MockDevice")
        doReturn(defaultTarget)
            .whenever(mockBassClientService)
            .findTargetGroupDevicesForAuracastJoin()

        looper = TestLooper()
        manager =
            AuracastDiscoveryManager(
                mockContext,
                mockBassClientService,
                storage,
                looper.looper,
                testScope,
            )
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
    fun screenUnlocked_noLeAudioDeviceConnected_doesNotStartScan() {
        val emptyTarget = BassClientService.AuracastReceiverGroup(emptyList(), "MockDevice")
        doReturn(emptyTarget)
            .whenever(mockBassClientService)
            .findTargetGroupDevicesForAuracastJoin()
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())

        val screenStateReceiver = receiverCaptor.allValues[0]

        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        verify(mockBassClientService, times(0)).startLowPowerSearchingForSources(any())
    }

    @Test
    fun startScanFailed_resetsIsScanRequested() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        // Trigger screen unlock first time -> starts scan -> isScanRequested = true
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))
        verify(mockBassClientService).startLowPowerSearchingForSources(emptyList())

        // Simulate start scan failure callback
        scanCallback.onScanStartFailed(1)
        looper.dispatchAll() // Dispatch handler posts

        // Trigger screen unlock second time -> should retry starting scan
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        // Should be called a second time (total: 2)
        verify(mockBassClientService, times(2)).startLowPowerSearchingForSources(emptyList())
    }

    @Test
    fun stopScanFailed_resetsIsScanRequested() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        // Start scan first
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))
        verify(mockBassClientService).startLowPowerSearchingForSources(emptyList())

        // Trigger screen off first time -> stops scan -> isScanRequested = false
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_SCREEN_OFF))
        verify(mockBassClientService).stopSearchingForSources()

        // Simulate stop scan failure callback
        scanCallback.onScanStopFailed(1)
        looper.dispatchAll() // Sets isScanRequested = true

        // Trigger screen off second time -> should retry stopping scan
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_SCREEN_OFF))

        // Should be called a second time (total: 2)
        verify(mockBassClientService, times(2)).stopSearchingForSources()
    }

    @Test
    fun scanControlGating_ignoresRedundantRequests() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]

        // Trigger screen unlock -> starts scan -> isScanRequested = true
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))
        verify(mockBassClientService).startLowPowerSearchingForSources(emptyList())

        // Redundant unlock -> ignored by gating
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))
        verify(mockBassClientService).startLowPowerSearchingForSources(emptyList())

        // Trigger screen off -> stops scan -> isScanRequested = false
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_SCREEN_OFF))
        verify(mockBassClientService).stopSearchingForSources()

        // Redundant screen off -> ignored by gating
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_SCREEN_OFF))
        verify(mockBassClientService).stopSearchingForSources()
    }

    @Test
    fun screenUnlocked_duringCooldown_doesNotStartScan() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())

        val screenStateReceiver = receiverCaptor.allValues[0]
        val actionReceiver = receiverCaptor.allValues[1]

        // Trigger dismissal to set repeat delay
        val dismissIntent = Intent(AuracastDiscoveryManager.ACTION_NOTIFICATION_DISMISSED)
        actionReceiver.onReceive(mockContext, dismissIntent)

        // Now trigger screen unlock
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        // Verify that startScan was NOT called after dismissal
        verify(mockBassClientService, times(0)).startLowPowerSearchingForSources(any())
    }

    @Test
    fun screenOff_stopsScan() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())

        val screenStateReceiver = receiverCaptor.allValues[0]

        // Start scan first
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))
        verify(mockBassClientService).startLowPowerSearchingForSources(emptyList())

        // Now stop it
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_SCREEN_OFF))

        verify(mockBassClientService).stopSearchingForSources()
    }

    @Test
    fun actionConnectToStream_addAuracastSource() {
        manager.start()
        looper.dispatchAll()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())

        val actionReceiver = receiverCaptor.allValues[1]

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())

        val scanCallback = callbackCaptor.firstValue

        // Start scan first to set isScanRequested = true
        val screenStateReceiver = receiverCaptor.allValues[0]
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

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
        verify(mockBassClientService, times(0)).stopSearchingForSources()
    }

    @Test
    fun actionNotificationTappedSettings_launchesSettingsAndDoesNotBlocklist() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        val actionReceiver = receiverCaptor.allValues[1]

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata).broadcastId
        doReturn(false).whenever(mockMetadata).isEncrypted
        doReturn("TestStream").whenever(mockMetadata).broadcastName

        // 1. Unlock to start scan
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        // 2. Find source to trigger notification and add to session tracker
        scanCallback.onSourceFound(mockDevice, mockMetadata)
        looper.dispatchAll()
        looper.moveTimeForward(30000)
        looper.dispatchAll()

        // 3. Tap notification (launches settings)
        val intent = Intent(AuracastDiscoveryManager.ACTION_NOTIFICATION_TAPPED_SETTINGS)
        actionReceiver.onReceive(mockContext, intent)

        // Verify actions
        verify(mockNotificationManager).cancel(AuracastUtils.NOTIFICATION_ID)
        verify(mockBassClientService, times(0)).stopSearchingForSources()

        verify(mockContext)
            .startActivity(
                intentThat(
                    hasAction(ACTION_BLUETOOTH_AUDIO_STREAMS_SETTINGS),
                    hasPackage(SETTINGS_PACKAGE),
                )
            )

        // Verify blocklist is empty immediately after tap
        var blocklist = storage.getAuracastBlocklistedBroadcastNames()
        assertThat(blocklist).isEmpty()

        // 4. Screen off -> should STILL not blocklist because it was cleared on tap
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_SCREEN_OFF))
        looper.dispatchAll()

        // Verify blocklist is still empty
        blocklist = storage.getAuracastBlocklistedBroadcastNames()
        assertThat(blocklist).isEmpty()
    }

    @Test
    fun actionNotificationTappedSettings_audioStreamsNotSupported_fallsBackToBluetoothSettings() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        val actionReceiver = receiverCaptor.allValues[1]

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata).broadcastId
        doReturn(false).whenever(mockMetadata).isEncrypted
        doReturn("TestStream").whenever(mockMetadata).broadcastName

        // 1. Unlock to start scan
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        // 2. Find source to trigger notification
        scanCallback.onSourceFound(mockDevice, mockMetadata)
        looper.dispatchAll()
        looper.moveTimeForward(30000)
        looper.dispatchAll()

        // Mock startActivity to throw ActivityNotFoundException for
        // ACTION_BLUETOOTH_AUDIO_STREAMS_SETTINGS
        org.mockito.kotlin
            .doThrow(android.content.ActivityNotFoundException())
            .whenever(mockContext)
            .startActivity(
                intentThat(
                    hasAction(ACTION_BLUETOOTH_AUDIO_STREAMS_SETTINGS),
                    hasPackage(SETTINGS_PACKAGE),
                )
            )

        // 3. Tap notification
        val intent = Intent(AuracastDiscoveryManager.ACTION_NOTIFICATION_TAPPED_SETTINGS)
        actionReceiver.onReceive(mockContext, intent)

        // Verify fallback was attempted
        verify(mockContext)
            .startActivity(
                intentThat(
                    hasAction(android.provider.Settings.ACTION_BLUETOOTH_SETTINGS),
                    hasPackage(SETTINGS_PACKAGE),
                )
            )
    }

    @Test
    fun actionNotificationDismissed_stopsScanAndSetsRepeatDelay() {
        manager.start()
        looper.dispatchAll()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())

        val screenStateReceiver = receiverCaptor.allValues[0]
        val actionReceiver = receiverCaptor.allValues[1]

        // Unlock to start scan first
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))
        verify(mockBassClientService, times(1)).startLowPowerSearchingForSources(emptyList())

        // Trigger dismissal with stream names
        val dismissIntent = Intent(AuracastDiscoveryManager.ACTION_NOTIFICATION_DISMISSED)
        actionReceiver.onReceive(mockContext, dismissIntent)

        // Verify that stopSearchingForSources WAS called on dismissal
        verify(mockBassClientService, times(1)).stopSearchingForSources()

        // Try to unlock again (during cooldown)
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        // Verify that scan was NOT started again (still times(1) total)
        verify(mockBassClientService, times(1)).startLowPowerSearchingForSources(any())
    }

    @Test
    fun actionNotificationDismissed_blocklistsStream() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        val actionReceiver = receiverCaptor.allValues[1]

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata).broadcastId
        doReturn(false).whenever(mockMetadata).isEncrypted
        doReturn("TestStream").whenever(mockMetadata).broadcastName

        // Unlock to start scan
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        // Find source to trigger notification and add to session tracker
        scanCallback.onSourceFound(mockDevice, mockMetadata)
        looper.dispatchAll()
        looper.moveTimeForward(30000)
        looper.dispatchAll()

        // Trigger dismissal
        val dismissIntent = Intent(AuracastDiscoveryManager.ACTION_NOTIFICATION_DISMISSED)
        actionReceiver.onReceive(mockContext, dismissIntent)

        // Verify it is blocklisted
        val blocklist = storage.getAuracastBlocklistedBroadcastNames()
        assertThat(blocklist).containsKey("TestStream")
        assertThat(blocklist["TestStream"]!!).isGreaterThan(System.currentTimeMillis())
    }

    @Test
    fun actionNotificationDismissed_blocklistsMultipleStreams() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        val actionReceiver = receiverCaptor.allValues[1]

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()

        val mockMetadata1 = mock<BluetoothLeBroadcastMetadata>()
        doReturn(41).whenever(mockMetadata1).broadcastId
        doReturn(false).whenever(mockMetadata1).isEncrypted
        doReturn("Stream1").whenever(mockMetadata1).broadcastName

        val mockMetadata2 = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata2).broadcastId
        doReturn(false).whenever(mockMetadata2).isEncrypted
        doReturn("Stream2").whenever(mockMetadata2).broadcastName

        // Unlock to start scan
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        // Find both sources
        scanCallback.onSourceFound(mockDevice, mockMetadata1)
        scanCallback.onSourceFound(mockDevice, mockMetadata2)
        looper.dispatchAll()

        // Trigger dismissal
        val dismissIntent = Intent(AuracastDiscoveryManager.ACTION_NOTIFICATION_DISMISSED)
        actionReceiver.onReceive(mockContext, dismissIntent)

        // Verify both are blocklisted
        val blocklist = storage.getAuracastBlocklistedBroadcastNames()
        assertThat(blocklist).containsKey("Stream1")
        assertThat(blocklist).containsKey("Stream2")
        assertThat(blocklist["Stream1"]!!).isGreaterThan(System.currentTimeMillis())
        assertThat(blocklist["Stream2"]!!).isGreaterThan(System.currentTimeMillis())
    }

    @Test
    fun notifySourceUpdate_suppressesBlocklistedStream() {
        runBlocking {
            storage.addAuracastBlocklistedBroadcastName(
                "TestStream",
                System.currentTimeMillis() + 86400000L,
            )
        }

        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())

        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata).broadcastId
        doReturn(false).whenever(mockMetadata).isEncrypted
        doReturn("TestStream").whenever(mockMetadata).broadcastName

        scanCallback.onSourceFound(mockDevice, mockMetadata)
        looper.dispatchAll()
        looper.moveTimeForward(30000)
        looper.dispatchAll()

        // Verify notification suppressed
        verify(mockNotificationManager, times(0)).notify(any(), any())
    }

    @Test
    fun notifySourceUpdate_expiredBlocklistStream_showsNotification() {
        runBlocking {
            storage.addAuracastBlocklistedBroadcastName(
                "TestStream",
                System.currentTimeMillis() - 1000L,
            )
        }

        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())

        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata).broadcastId
        doReturn(false).whenever(mockMetadata).isEncrypted
        doReturn("TestStream").whenever(mockMetadata).broadcastName

        scanCallback.onSourceFound(mockDevice, mockMetadata)
        looper.dispatchAll()
        looper.moveTimeForward(30000)
        looper.dispatchAll()

        val notificationCaptor = argumentCaptor<Notification>()
        verify(mockNotificationManager).notify(any(), notificationCaptor.capture())
        val notification = notificationCaptor.firstValue
        val title = notification.extras.getCharSequence(Notification.EXTRA_TITLE)
        assertThat(title.toString()).isEqualTo("MockMessage")
    }

    @Test
    fun notifySourceUpdate_activeBlocklistStream_suppressesNotification() {
        runBlocking {
            storage.addAuracastBlocklistedBroadcastName(
                "TestStream",
                System.currentTimeMillis() + 86400000L,
            )
        }

        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())

        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata).broadcastId
        doReturn(false).whenever(mockMetadata).isEncrypted
        doReturn("TestStream").whenever(mockMetadata).broadcastName

        scanCallback.onSourceFound(mockDevice, mockMetadata)
        looper.dispatchAll()
        looper.moveTimeForward(30000)
        looper.dispatchAll()

        verify(mockNotificationManager, times(0)).notify(any(), any())
    }

    @Test
    fun onSourceFound_firstSource_startsDelayRunnable() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata).broadcastId
        doReturn(false).whenever(mockMetadata).isEncrypted

        scanCallback.onSourceFound(mockDevice, mockMetadata)
        looper.dispatchAll()

        // Verify notification NOT shown yet (due to delay)
        verify(mockNotificationManager, times(0)).notify(any(), any())
        // Advance time to make delay runnable ready
        looper.moveTimeForward(30000)
        // Now dispatch messages
        assertThat(looper.dispatchAll()).isEqualTo(1)
        // Verify notification IS shown after dispatch
        val notificationCaptor = argumentCaptor<Notification>()
        verify(mockNotificationManager).notify(any(), notificationCaptor.capture())
        val notification = notificationCaptor.firstValue
        val title = notification.extras.getCharSequence(Notification.EXTRA_TITLE)
        assertThat(title.toString()).isEqualTo("MockMessage")
    }

    @Test
    fun onSourceFound_multipleSources_cancelsDelayRunnable() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata1 = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata1).broadcastId
        doReturn(false).whenever(mockMetadata1).isEncrypted

        val mockMetadata2 = mock<BluetoothLeBroadcastMetadata>()
        doReturn(43).whenever(mockMetadata2).broadcastId
        doReturn(false).whenever(mockMetadata2).isEncrypted

        // First source
        scanCallback.onSourceFound(mockDevice, mockMetadata1)
        // Second source found before delay expires
        scanCallback.onSourceFound(mockDevice, mockMetadata2)

        // Verify notification IS shown immediately (or after dispatching what was posted for
        // immediate execution)
        looper.dispatchAll()

        verify(mockNotificationManager).notify(any(), any())
    }

    @Test
    fun notifySourceUpdate_suppressesIfAllEncrypted() {
        manager.start()
        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata).broadcastId
        doReturn(true).whenever(mockMetadata).isEncrypted // Encrypted!

        scanCallback.onSourceFound(mockDevice, mockMetadata)
        looper.dispatchAll()
        looper.moveTimeForward(30000)
        looper.dispatchAll()
        // Verify notification suppressed
        verify(mockNotificationManager, times(0)).notify(any(), any())
    }

    @Test
    fun notifySourceUpdate_suppressesIfNoLeAudioConnected() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val emptyTarget = BassClientService.AuracastReceiverGroup(emptyList(), "MockDevice")
        doReturn(emptyTarget)
            .whenever(mockBassClientService)
            .findTargetGroupDevicesForAuracastJoin()

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata).broadcastId
        doReturn(false).whenever(mockMetadata).isEncrypted

        scanCallback.onSourceFound(mockDevice, mockMetadata)
        looper.dispatchAll()
        looper.moveTimeForward(30000)
        looper.dispatchAll()

        verify(mockNotificationManager, times(0)).notify(any(), any())
        verify(mockNotificationManager).cancel(AuracastUtils.NOTIFICATION_ID)
    }

    @Test
    fun notifySourceUpdate_showsNotificationIfLeAudioConnected() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata).broadcastId
        doReturn(false).whenever(mockMetadata).isEncrypted

        scanCallback.onSourceFound(mockDevice, mockMetadata)
        looper.dispatchAll()
        looper.moveTimeForward(30000)
        looper.dispatchAll()

        val notificationCaptor = argumentCaptor<Notification>()
        verify(mockNotificationManager).notify(any(), notificationCaptor.capture())
        val notification = notificationCaptor.firstValue
        val title = notification.extras.getCharSequence(Notification.EXTRA_TITLE)
        assertThat(title.toString()).isEqualTo("MockMessage")
    }

    @Test
    fun notifySourceUpdate_suppressesIfAlreadyJoined() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata).broadcastId
        doReturn(false).whenever(mockMetadata).isEncrypted

        // Mock target device group
        val mockTargetDevice = mock<BluetoothDevice>()
        val mockTarget =
            BassClientService.AuracastReceiverGroup(listOf(mockTargetDevice), "MockDevice")
        doReturn(mockTarget).whenever(mockBassClientService).findTargetGroupDevicesForAuracastJoin()
        // Mock that it's already joined to broadcastId 42
        val mockSourceState = mock<android.bluetooth.BluetoothLeBroadcastReceiveState>()
        doReturn(42).whenever(mockSourceState).broadcastId
        doReturn(listOf(mockSourceState))
            .whenever(mockBassClientService)
            .getAllSources(mockTargetDevice)

        scanCallback.onSourceFound(mockDevice, mockMetadata)
        looper.dispatchAll()
        looper.moveTimeForward(30000)
        looper.dispatchAll()

        // Verify notification suppressed
        verify(mockNotificationManager, times(0)).notify(any(), any())
    }

    @Test
    fun notifySourceUpdate_doesNotSuppressIfJoinedToOnlySomeSources() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata1 = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata1).broadcastId
        doReturn(false).whenever(mockMetadata1).isEncrypted
        doReturn("Stream1").whenever(mockMetadata1).broadcastName

        val mockMetadata2 = mock<BluetoothLeBroadcastMetadata>()
        doReturn(43).whenever(mockMetadata2).broadcastId
        doReturn(false).whenever(mockMetadata2).isEncrypted
        doReturn("Stream2").whenever(mockMetadata2).broadcastName

        // Mock target device group
        val mockTargetDevice = mock<BluetoothDevice>()
        val mockTarget =
            BassClientService.AuracastReceiverGroup(listOf(mockTargetDevice), "MockDevice")
        doReturn(mockTarget).whenever(mockBassClientService).findTargetGroupDevicesForAuracastJoin()

        // Mock that it's joined to broadcastId 42 but NOT 43
        val mockSourceState = mock<android.bluetooth.BluetoothLeBroadcastReceiveState>()
        doReturn(42).whenever(mockSourceState).broadcastId
        doReturn(listOf(mockSourceState))
            .whenever(mockBassClientService)
            .getAllSources(mockTargetDevice)

        // Find both sources
        scanCallback.onSourceFound(mockDevice, mockMetadata1)
        scanCallback.onSourceFound(mockDevice, mockMetadata2)
        looper.dispatchAll()

        // Verify notification is NOT suppressed
        verify(mockNotificationManager).notify(any(), any())
    }

    @Test
    fun notifySourceUpdate_joinedSourcesNotAddedToBlocklist() {
        manager.start()
        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        val actionReceiver = receiverCaptor.allValues[1]

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata1 = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata1).broadcastId
        doReturn(false).whenever(mockMetadata1).isEncrypted
        doReturn("Stream1").whenever(mockMetadata1).broadcastName

        val mockMetadata2 = mock<BluetoothLeBroadcastMetadata>()
        doReturn(43).whenever(mockMetadata2).broadcastId
        doReturn(false).whenever(mockMetadata2).isEncrypted
        doReturn("Stream2").whenever(mockMetadata2).broadcastName

        // Mock target device group
        val mockTargetDevice = mock<BluetoothDevice>()
        val mockTarget =
            BassClientService.AuracastReceiverGroup(listOf(mockTargetDevice), "MockDevice")
        doReturn(mockTarget).whenever(mockBassClientService).findTargetGroupDevicesForAuracastJoin()

        // Mock that it's joined to broadcastId 42 but NOT 43
        val mockSourceState = mock<android.bluetooth.BluetoothLeBroadcastReceiveState>()
        doReturn(42).whenever(mockSourceState).broadcastId
        doReturn(listOf(mockSourceState))
            .whenever(mockBassClientService)
            .getAllSources(mockTargetDevice)

        // Unlock to start scan
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        // Find both sources
        scanCallback.onSourceFound(mockDevice, mockMetadata1)
        scanCallback.onSourceFound(mockDevice, mockMetadata2)
        looper.dispatchAll()

        // Trigger dismissal
        val dismissIntent = Intent(AuracastDiscoveryManager.ACTION_NOTIFICATION_DISMISSED)
        actionReceiver.onReceive(mockContext, dismissIntent)
        looper.dispatchAll()

        // Verify only Stream2 (unjoined) is blocklisted, and Stream1 (joined) is NOT
        val blocklist = storage.getAuracastBlocklistedBroadcastNames()
        assertThat(blocklist).containsKey("Stream2")
        assertThat(blocklist).doesNotContainKey("Stream1")
    }

    @Test
    fun notifySourceUpdate_showsMultipleSourcesTitle() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata1 = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata1).broadcastId
        doReturn(false).whenever(mockMetadata1).isEncrypted

        val mockMetadata2 = mock<BluetoothLeBroadcastMetadata>()
        doReturn(43).whenever(mockMetadata2).broadcastId
        doReturn(false).whenever(mockMetadata2).isEncrypted

        scanCallback.onSourceFound(mockDevice, mockMetadata1)
        scanCallback.onSourceFound(mockDevice, mockMetadata2)

        looper.dispatchAll()

        val notificationCaptor = argumentCaptor<Notification>()
        verify(mockNotificationManager).notify(any(), notificationCaptor.capture())
        val notification = notificationCaptor.firstValue
        val title = notification.extras.getCharSequence(Notification.EXTRA_TITLE)
        assertThat(title.toString()).isEqualTo("MockString")
    }

    @Test
    fun actionNotificationDismissed_enforcesBlocklistLimit() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())

        val actionReceiver = receiverCaptor.allValues[1]

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val screenStateReceiver = receiverCaptor.allValues[0]
        val mockDevice = mock<BluetoothDevice>()

        for (i in 1..21) {
            screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

            val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
            doReturn(i).whenever(mockMetadata).broadcastId
            doReturn(false).whenever(mockMetadata).isEncrypted
            doReturn("Stream$i").whenever(mockMetadata).broadcastName

            scanCallback.onSourceFound(mockDevice, mockMetadata)
            looper.dispatchAll()
            looper.moveTimeForward(30000)
            looper.dispatchAll()

            val dismissIntent = Intent(AuracastDiscoveryManager.ACTION_NOTIFICATION_DISMISSED)
            actionReceiver.onReceive(mockContext, dismissIntent)
            looper.dispatchAll()
            manager.clearRepeatDelayForTesting()
            looper.moveTimeForward(900000)
        }

        val blocklist = storage.getAuracastBlocklistedBroadcastNames()
        assertThat(blocklist).doesNotContainKey("Stream1")
        assertThat(blocklist).containsKey("Stream21")
    }

    @Test
    fun onSourceLost_removesMetadata() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata).broadcastId
        doReturn(false).whenever(mockMetadata).isEncrypted

        scanCallback.onSourceFound(mockDevice, mockMetadata)
        looper.dispatchAll()
        looper.moveTimeForward(30000)
        looper.dispatchAll()

        // Verify notification shown for first found
        verify(mockNotificationManager).notify(any(), any())
        // Now lose source
        scanCallback.onSourceLost(42)
        looper.dispatchAll()
        // Find it again, should be treated as first source again (due to removal)
        scanCallback.onSourceFound(mockDevice, mockMetadata)
        looper.dispatchAll()
        // Verify notification NOT shown immediately (due to delay)
        verify(mockNotificationManager).notify(any(), any())
        looper.moveTimeForward(30000)
        looper.dispatchAll()
        // Verify notification IS shown after dispatch
        val notificationCaptor = argumentCaptor<Notification>()
        verify(mockNotificationManager, times(2)).notify(any(), notificationCaptor.capture())
        assertThat(notificationCaptor.allValues.size).isEqualTo(2)
        val title1 =
            notificationCaptor.allValues[0].extras.getCharSequence(Notification.EXTRA_TITLE)
        val title2 =
            notificationCaptor.allValues[1].extras.getCharSequence(Notification.EXTRA_TITLE)
        assertThat(title1.toString()).isEqualTo("MockMessage")
        assertThat(title2.toString()).isEqualTo("MockMessage")
    }

    @Test
    fun onScanStarted_dismissesNotification() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata).broadcastId
        doReturn(false).whenever(mockMetadata).isEncrypted
        doReturn("TestStream").whenever(mockMetadata).broadcastName

        // 1. Find source -> notification shown
        scanCallback.onSourceFound(mockDevice, mockMetadata)
        looper.dispatchAll()
        looper.moveTimeForward(30000)
        looper.dispatchAll()

        verify(mockNotificationManager)
            .notify(org.mockito.kotlin.eq(AuracastUtils.NOTIFICATION_ID), any())

        // 2. Start new scan -> notification dismissed
        scanCallback.onScanStarted()
        looper.dispatchAll()

        verify(mockNotificationManager).cancel(org.mockito.kotlin.eq(AuracastUtils.NOTIFICATION_ID))
    }

    @Test
    fun onScanStarted_whenNotificationPostedByNfc_doesNotDismissNotification() {
        manager.start()

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val mockNotification = mock<StatusBarNotification>()
        val nfcNotification =
            Notification().apply { extras.putBoolean(AuracastUtils.EXTRA_POSTED_BY_NFC, true) }
        doReturn(AuracastUtils.NOTIFICATION_ID).whenever(mockNotification).id
        doReturn(nfcNotification).whenever(mockNotification).notification
        doReturn(arrayOf(mockNotification)).whenever(mockNotificationManager).activeNotifications

        // Trigger scan start
        scanCallback.onScanStarted()
        looper.dispatchAll()

        // Notification should NOT be dismissed
        verify(mockNotificationManager, times(0)).cancel(AuracastUtils.NOTIFICATION_ID)
    }

    @Test
    fun notifiesOnceIn48HoursAcrossUnlocks_deferredBlocklist() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata).broadcastId
        doReturn(false).whenever(mockMetadata).isEncrypted
        doReturn("TestStream").whenever(mockMetadata).broadcastName

        // Unlock 1
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))
        scanCallback.onSourceFound(mockDevice, mockMetadata)
        looper.dispatchAll()
        // Allow notification to show
        looper.moveTimeForward(30000)
        looper.dispatchAll()

        // Verify notification shown for Unlock 1
        verify(mockNotificationManager, times(1)).notify(any(), any())

        // Verify it is NOT blocklisted yet (deferred until screen off/lock)
        var blocklist = storage.getAuracastBlocklistedBroadcastNames()
        assertThat(blocklist).doesNotContainKey("TestStream")

        // Screen off (lock) -> triggers stopScan which should blocklist
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_SCREEN_OFF))
        scanCallback.onScanStopped()
        looper.dispatchAll()

        // Verify it IS blocklisted for 48 hours now
        blocklist = storage.getAuracastBlocklistedBroadcastNames()
        assertThat(blocklist).containsKey("TestStream")
        val expiration = blocklist["TestStream"]!!
        val expectedMinExpiration = System.currentTimeMillis() + 47.hours.inWholeMilliseconds
        assertThat(expiration).isGreaterThan(expectedMinExpiration)

        // Unlock 2 (should not notify because it is blocklisted)
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))
        scanCallback.onSourceFound(mockDevice, mockMetadata)
        looper.dispatchAll()
        looper.moveTimeForward(30000)
        looper.dispatchAll()

        // Verify notification count is still 1 (no new notification for Unlock 2)
        verify(mockNotificationManager, times(1)).notify(any(), any())
    }

    @Test
    fun screenUnlocked_inCall_doesNotStartScan() {
        doReturn(AudioManager.MODE_IN_CALL).whenever(mockAudioManager).mode
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]

        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        verify(mockBassClientService, times(0)).startLowPowerSearchingForSources(any())
    }

    @Test
    fun screenUnlocked_inCommunication_doesNotStartScan() {
        doReturn(AudioManager.MODE_IN_COMMUNICATION).whenever(mockAudioManager).mode
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]

        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        verify(mockBassClientService, times(0)).startLowPowerSearchingForSources(any())
    }

    @Test
    fun screenUnlocked_inRingtone_doesNotStartScan() {
        doReturn(AudioManager.MODE_RINGTONE).whenever(mockAudioManager).mode
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]

        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        verify(mockBassClientService, times(0)).startLowPowerSearchingForSources(any())
    }

    @Test
    fun notifySourceUpdate_inCall_suppressesNotification() {
        manager.start()

        val receiverCaptor = argumentCaptor<BroadcastReceiver>()
        verify(mockContext, times(2)).registerReceiver(receiverCaptor.capture(), any(), any<Int>())
        val screenStateReceiver = receiverCaptor.allValues[0]
        screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

        val callbackCaptor = argumentCaptor<BassClientScanCallback>()
        verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
        val scanCallback = callbackCaptor.firstValue

        val mockDevice = mock<BluetoothDevice>()
        val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
        doReturn(42).whenever(mockMetadata).broadcastId
        doReturn(false).whenever(mockMetadata).isEncrypted
        doReturn("TestStream").whenever(mockMetadata).broadcastName

        // Set state to IN_CALL before notification delay expires
        doReturn(AudioManager.MODE_IN_CALL).whenever(mockAudioManager).mode

        scanCallback.onSourceFound(mockDevice, mockMetadata)
        looper.dispatchAll()
        looper.moveTimeForward(30000)
        looper.dispatchAll()

        verify(mockNotificationManager, times(0)).notify(any(), any())
    }

    @Test
    fun testMetrics_discoveryScan_startAndEnd() {
        val session =
            ExtendedMockito.mockitoSession()
                .mockStatic(BluetoothStatsLog::class.java)
                .startMocking()
        try {
            manager.start()
            val receiverCaptor = argumentCaptor<BroadcastReceiver>()
            verify(mockContext, times(2))
                .registerReceiver(receiverCaptor.capture(), any(), any<Int>())
            val screenStateReceiver = receiverCaptor.allValues[0]

            val callbackCaptor = argumentCaptor<BassClientScanCallback>()
            verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
            val scanCallback = callbackCaptor.firstValue

            screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))
            ExtendedMockito.verify {
                BluetoothStatsLog.write(
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED
                    ),
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog
                            .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_SCAN
                    ),
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__START
                    ),
                    org.mockito.ArgumentMatchers.anyInt(),
                    org.mockito.ArgumentMatchers.eq(0),
                    org.mockito.kotlin.any<ByteArray>(),
                )
            }

            screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_SCREEN_OFF))
            scanCallback.onScanStopped()
            ExtendedMockito.verify {
                BluetoothStatsLog.write(
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED
                    ),
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog
                            .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_SCAN
                    ),
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__END
                    ),
                    org.mockito.ArgumentMatchers.anyInt(),
                    org.mockito.ArgumentMatchers.eq(0),
                    org.mockito.kotlin.any<ByteArray>(),
                )
            }
        } finally {
            session.finishMocking()
        }
    }

    @Test
    fun testMetrics_discoveryScan_failures() {
        val session =
            ExtendedMockito.mockitoSession()
                .mockStatic(BluetoothStatsLog::class.java)
                .startMocking()
        try {
            manager.start()
            val callbackCaptor = argumentCaptor<BassClientScanCallback>()
            verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
            val scanCallback = callbackCaptor.firstValue

            scanCallback.onScanStartFailed(1)
            ExtendedMockito.verify {
                BluetoothStatsLog.write(
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED
                    ),
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog
                            .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_SCAN
                    ),
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__FAIL
                    ),
                    org.mockito.ArgumentMatchers.anyInt(),
                    org.mockito.ArgumentMatchers.eq(0),
                    org.mockito.kotlin.any<ByteArray>(),
                )
            }

            scanCallback.onScanStopFailed(1)
            ExtendedMockito.verify(
                {
                    BluetoothStatsLog.write(
                        org.mockito.ArgumentMatchers.eq(
                            BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED
                        ),
                        org.mockito.ArgumentMatchers.eq(
                            BluetoothStatsLog
                                .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_SCAN
                        ),
                        org.mockito.ArgumentMatchers.eq(
                            BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__FAIL
                        ),
                        org.mockito.ArgumentMatchers.anyInt(),
                        org.mockito.ArgumentMatchers.eq(0),
                        org.mockito.kotlin.any<ByteArray>(),
                    )
                },
                ExtendedMockito.times(2),
            )
        } finally {
            session.finishMocking()
        }
    }

    @Test
    fun testMetrics_discoveryNotification_shownAndConnect() {
        val session =
            ExtendedMockito.mockitoSession()
                .mockStatic(BluetoothStatsLog::class.java)
                .startMocking()
        try {
            val mockDevice = mock<BluetoothDevice>()
            val target = BassClientService.AuracastReceiverGroup(listOf(mockDevice), "MyEarbuds")
            doReturn(target).whenever(mockBassClientService).findTargetGroupDevicesForAuracastJoin()

            manager.start()
            val receiverCaptor = argumentCaptor<BroadcastReceiver>()
            verify(mockContext, times(2))
                .registerReceiver(receiverCaptor.capture(), any(), any<Int>())
            val screenStateReceiver = receiverCaptor.allValues[0]
            val actionReceiver = receiverCaptor.allValues[1]

            val callbackCaptor = argumentCaptor<BassClientScanCallback>()
            verify(mockBassClientService).registerInternalScanCallback(callbackCaptor.capture())
            val scanCallback = callbackCaptor.firstValue

            // Start scan to set isScanRequested = true
            screenStateReceiver.onReceive(mockContext, Intent(Intent.ACTION_USER_PRESENT))

            val mockSource = mock<BluetoothDevice>()
            val mockMetadata = mock<BluetoothLeBroadcastMetadata>()
            doReturn(101).whenever(mockMetadata).broadcastId
            doReturn("AuracastTest").whenever(mockMetadata).broadcastName
            doReturn(false).whenever(mockMetadata).isEncrypted

            scanCallback.onSourceFound(mockSource, mockMetadata)
            looper.dispatchAll()
            looper.moveTimeForward(30000)
            looper.dispatchAll()

            ExtendedMockito.verify {
                BluetoothStatsLog.write(
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED
                    ),
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog
                            .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_NOTIFICATION
                    ),
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__START
                    ),
                    org.mockito.ArgumentMatchers.anyInt(),
                    org.mockito.ArgumentMatchers.eq(0),
                    org.mockito.kotlin.any<ByteArray>(),
                )
            }

            val connectIntent =
                Intent(AuracastDiscoveryManager.ACTION_CONNECT_TO_STREAM).apply {
                    putExtra(AuracastDiscoveryManager.EXTRA_BROADCAST_ID, 101)
                }
            actionReceiver.onReceive(mockContext, connectIntent)

            ExtendedMockito.verify {
                BluetoothStatsLog.write(
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED
                    ),
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog
                            .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_NOTIFICATION
                    ),
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__SUCCESS
                    ),
                    org.mockito.ArgumentMatchers.anyInt(),
                    org.mockito.ArgumentMatchers.eq(0),
                    org.mockito.kotlin.any<ByteArray>(),
                )
            }
        } finally {
            session.finishMocking()
        }
    }

    @Test
    fun testMetrics_discoveryNotification_dismissed() {
        val session =
            ExtendedMockito.mockitoSession()
                .mockStatic(BluetoothStatsLog::class.java)
                .startMocking()
        try {
            manager.start()
            val receiverCaptor = argumentCaptor<BroadcastReceiver>()
            verify(mockContext, times(2))
                .registerReceiver(receiverCaptor.capture(), any(), any<Int>())
            val actionReceiver = receiverCaptor.allValues[1]

            val dismissIntent = Intent(AuracastDiscoveryManager.ACTION_NOTIFICATION_DISMISSED)
            actionReceiver.onReceive(mockContext, dismissIntent)

            ExtendedMockito.verify {
                BluetoothStatsLog.write(
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED
                    ),
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog
                            .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_NOTIFICATION
                    ),
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__END
                    ),
                    org.mockito.ArgumentMatchers.anyInt(),
                    org.mockito.ArgumentMatchers.eq(0),
                    org.mockito.kotlin.any<ByteArray>(),
                )
            }
        } finally {
            session.finishMocking()
        }
    }

    @Test
    fun testMetrics_discoveryNotification_connect_invalidBroadcastId_logsFail() {
        val session =
            ExtendedMockito.mockitoSession()
                .mockStatic(BluetoothStatsLog::class.java)
                .startMocking()
        try {
            manager.start()
            val receiverCaptor = argumentCaptor<BroadcastReceiver>()
            verify(mockContext, times(2))
                .registerReceiver(receiverCaptor.capture(), any(), any<Int>())
            val actionReceiver = receiverCaptor.allValues[1]

            val connectIntent =
                Intent(AuracastDiscoveryManager.ACTION_CONNECT_TO_STREAM).apply {
                    putExtra(AuracastDiscoveryManager.EXTRA_BROADCAST_ID, -1)
                }
            actionReceiver.onReceive(mockContext, connectIntent)

            ExtendedMockito.verify {
                BluetoothStatsLog.write(
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED
                    ),
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog
                            .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_NOTIFICATION
                    ),
                    org.mockito.ArgumentMatchers.eq(
                        BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__FAIL
                    ),
                    org.mockito.ArgumentMatchers.anyInt(),
                    org.mockito.ArgumentMatchers.eq(0),
                    org.mockito.kotlin.any<ByteArray>(),
                )
            }

            ExtendedMockito.verify(
                {
                    BluetoothStatsLog.write(
                        org.mockito.ArgumentMatchers.eq(
                            BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED
                        ),
                        org.mockito.ArgumentMatchers.eq(
                            BluetoothStatsLog
                                .BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__EVENT_TYPE__LE_AUDIO_BROADCAST_AURACAST_DISCOVERY_NOTIFICATION
                        ),
                        org.mockito.ArgumentMatchers.eq(
                            BluetoothStatsLog.BLUETOOTH_CROSS_LAYER_EVENT_REPORTED__STATE__SUCCESS
                        ),
                        org.mockito.ArgumentMatchers.anyInt(),
                        org.mockito.ArgumentMatchers.eq(0),
                        org.mockito.kotlin.any<ByteArray>(),
                    )
                },
                org.mockito.Mockito.never(),
            )
        } finally {
            session.finishMocking()
        }
    }
}
