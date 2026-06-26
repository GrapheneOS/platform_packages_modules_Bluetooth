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

package com.android.bluetooth.auracast.auracast_mic

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.service.quicksettings.Tile
import androidx.test.filters.SmallTest
import androidx.test.platform.app.InstrumentationRegistry
import com.android.tests.bluetooth.BluetoothTestRunner
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mockito.spy
import org.mockito.Mockito.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.doNothing
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever

@SmallTest
@RunWith(BluetoothTestRunner::class)
class AuracastMicTileServiceTest {

    private lateinit var service: AuracastMicTileService
    private lateinit var tile: Tile
    private lateinit var bluetoothAdapter: BluetoothAdapter
    private lateinit var bluetoothManager: BluetoothManager

    @Before
    fun setUp() {
        service = spy(AuracastMicTileService())
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        doReturn(context.packageName).whenever(service).packageName
        doReturn(context.resources).whenever(service).resources
        doReturn("Auracast Mic").whenever(service).getString(any<Int>())
        doReturn(android.os.Process.myUserHandle()).whenever(service).user
        doReturn(context.contentResolver).whenever(service).contentResolver
        doReturn(null).whenever(service).attributionTag
        doReturn(null)
            .whenever(service)
            .registerReceiver(any<BroadcastReceiver>(), any<IntentFilter>(), any<Int>())
        doNothing().whenever(service).unregisterReceiver(any<BroadcastReceiver>())

        tile = mock<Tile>()
        doReturn(tile).whenever(service).qsTile

        bluetoothManager = mock<BluetoothManager>()
        bluetoothAdapter = mock<BluetoothAdapter>()
        doReturn(bluetoothAdapter).whenever(bluetoothManager).adapter
        doReturn(bluetoothManager).whenever(service).getSystemService(BluetoothManager::class.java)
    }

    @Test
    fun onStartListening_whenAdapterDisabled_tileUnavailable() {
        doReturn(false).whenever(bluetoothAdapter).isEnabled

        service.onStartListening()
        verify(tile).state = Tile.STATE_UNAVAILABLE
        verify(tile).updateTile()
        service.onStopListening()
    }

    @Test
    fun onStartListening_whenAdapterEnabled_updatesTileStateAndReceivesBroadcasts() {
        doReturn(true).whenever(bluetoothAdapter).isEnabled
        AuracastMicService.isServiceRunning = true

        service.onStartListening()
        verify(tile).state = Tile.STATE_ACTIVE
        verify(tile).updateTile()

        val captor = argumentCaptor<BroadcastReceiver>()
        verify(service)
            .registerReceiver(
                captor.capture(),
                any<IntentFilter>(),
                eq(Context.RECEIVER_NOT_EXPORTED),
            )
        val receiver = captor.firstValue

        AuracastMicService.isServiceRunning = false
        receiver.onReceive(service, Intent(AuracastMicService.ACTION_SERVICE_STATE_CHANGED))
        verify(tile).state = Tile.STATE_INACTIVE

        val offIntent =
            Intent(BluetoothAdapter.ACTION_STATE_CHANGED).apply {
                putExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.STATE_OFF)
            }
        receiver.onReceive(service, offIntent)
        verify(tile).state = Tile.STATE_UNAVAILABLE

        val onIntent =
            Intent(BluetoothAdapter.ACTION_STATE_CHANGED).apply {
                putExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.STATE_ON)
            }
        receiver.onReceive(service, onIntent)

        service.onStopListening()
    }

    @Test
    fun onClick_startsActivityAndCollapses() {
        doNothing().whenever(service).startActivityAndCollapse(any<android.app.PendingIntent>())
        service.onClick()
        verify(service).startActivityAndCollapse(any<android.app.PendingIntent>())
    }

    @Test
    fun testStateReceiver_events() {
        doReturn(tile).whenever(service).qsTile
        doReturn(true).whenever(bluetoothAdapter).isEnabled

        // Start listening to setup receiver
        service.onStartListening()

        val captor = argumentCaptor<BroadcastReceiver>()
        verify(service).registerReceiver(captor.capture(), any<IntentFilter>(), any<Int>())
        val receiver = captor.firstValue

        // SERVICE_STATE_CHANGED
        AuracastMicService.isServiceRunning = true
        receiver.onReceive(service, Intent(AuracastMicService.ACTION_SERVICE_STATE_CHANGED))
        verify(tile, org.mockito.Mockito.atLeastOnce()).state = Tile.STATE_ACTIVE

        // BT state turns off
        val tOffIntent =
            Intent(BluetoothAdapter.ACTION_STATE_CHANGED).apply {
                putExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.STATE_TURNING_OFF)
            }
        receiver.onReceive(service, tOffIntent)
        verify(tile, org.mockito.Mockito.atLeastOnce()).state = Tile.STATE_UNAVAILABLE

        // BT state off
        val offIntent =
            Intent(BluetoothAdapter.ACTION_STATE_CHANGED).apply {
                putExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.STATE_OFF)
            }
        receiver.onReceive(service, offIntent)
        verify(tile, org.mockito.Mockito.atLeastOnce()).state = Tile.STATE_UNAVAILABLE

        // BT state turns on
        val onIntent =
            Intent(BluetoothAdapter.ACTION_STATE_CHANGED).apply {
                putExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.STATE_ON)
            }
        // When BT turns on, it restores state
        AuracastMicService.isServiceRunning = false
        receiver.onReceive(service, onIntent)
        verify(tile, org.mockito.Mockito.atLeastOnce()).state = Tile.STATE_INACTIVE
    }
}
