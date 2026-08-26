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

import android.bluetooth.State
import android.os.Build
import android.os.Looper
import android.os.Message
import android.os.SystemProperties
import android.util.Log
import com.android.bluetooth.Util
import com.android.internal.util.StateMachine

private const val TAG = Util.BT_PREFIX + "AdapterState"

// This state machine handles Bluetooth Adapter states.
// Stable States:
//      {@link Off}: Initial State
//      {@link BleOn} : Bluetooth Low Energy, Including GATT, is on
//      {@link On} : Bluetooth is on (All supported profiles)
//
// Transition States:
//      {@link TurningBleOn} : Off to BleOn
//      {@link TurningBleOff} : BleOn to Off
//      {@link TurningOn} : BleOn to On
//      {@link TurningOff} : On to TurningBleOff
//
//           OFF ⮜─────────────────╮
//             ⮟                   │
//             │                   ⮝
//  TurningBleOn ➤─── Timeout ➤─── TurningBleOff
//             ⮟                   │
//             │                   ⮝
//        BLE_ON ➤─────────────────┤
//             ⮟                   │
//             │                   ⮝
//     TurningOn ➤─── Timeout ➤─── TurningOff
//             ⮟                   │
//             │                   │
//            ON ➤─────────────────╯
//
class AdapterState(private var adapterService: AdapterService?, looper: Looper) :
    StateMachine(TAG, looper) {

    companion object {
        const val USER_TURN_ON = 1
        const val USER_TURN_OFF = 2
        const val BLE_TURN_ON = 3
        const val BLE_TURN_OFF = 4
        const val BREDR_STARTED = 5
        const val BREDR_STOPPED = 6
        const val BLE_STARTED = 7
        const val BLE_STOPPED = 8
        const val BREDR_START_TIMEOUT = 9
        const val BREDR_STOP_TIMEOUT = 10
        const val BLE_STOP_TIMEOUT = 11
        const val BLE_START_TIMEOUT = 12
    }

    private val DEGRADED_PERFORMANCE =
        SystemProperties.getBoolean("bluetooth.hardware.degraded_performance_mode.enabled", false)
    // See android.os.Build.HW_TIMEOUT_MULTIPLIER. This should not be set on real hw
    private val HW_MULTIPLIER = SystemProperties.getInt("ro.hw_timeout_multiplier", 1)

    private val BLE_START_TIMEOUT_DELAY: Int
    private val BLE_STOP_TIMEOUT_DELAY: Int
    private val BREDR_START_TIMEOUT_DELAY: Int
    private val BREDR_STOP_TIMEOUT_DELAY: Int
    private val isAtMost25Q4 = Build.VERSION.SDK_INT_FULL <= Build.VERSION_CODES_FULL.BAKLAVA_1

    init {
        // Values must not be lower than the one in stack.cc
        var defaultDelay = 4_000 * HW_MULTIPLIER
        // Validate the configuration when property is enabled or for new devices after 25Q4.
        if (
            DEGRADED_PERFORMANCE &&
                (!SystemProperties.get("ro.bluetooth.ble_start_timeout_delay").isEmpty() ||
                    !SystemProperties.get("ro.bluetooth.ble_stop_timeout_delay").isEmpty() ||
                    !SystemProperties.get("bluetooth.gd.start_timeout").isEmpty() ||
                    !SystemProperties.get("bluetooth.gd.stop_timeout").isEmpty())
        ) {
            throw IllegalStateException("Bluetooth timeout properties are incorrect")
        }
        if (DEGRADED_PERFORMANCE || HW_MULTIPLIER != 1) {
            defaultDelay = 8_000 * HW_MULTIPLIER
            BLE_START_TIMEOUT_DELAY = defaultDelay
            BLE_STOP_TIMEOUT_DELAY = defaultDelay
        } else {
            defaultDelay = 4_000
            // Tolerate property usage on older devices
            if (isAtMost25Q4) {
                BLE_START_TIMEOUT_DELAY =
                    SystemProperties.getInt("ro.bluetooth.ble_start_timeout_delay", defaultDelay)
                BLE_STOP_TIMEOUT_DELAY =
                    SystemProperties.getInt("ro.bluetooth.ble_stop_timeout_delay", defaultDelay)
            } else {
                BLE_START_TIMEOUT_DELAY = defaultDelay
                BLE_STOP_TIMEOUT_DELAY = defaultDelay
            }
        }
        BREDR_START_TIMEOUT_DELAY = defaultDelay
        BREDR_STOP_TIMEOUT_DELAY = defaultDelay
    }

    private val turningOn = TurningOn(State.TURNING_ON)
    private val turningBleOn = TurningBleOn(State.BLE_TURNING_ON)
    private val turningOff = TurningOff(State.TURNING_OFF)
    private val turningBleOff = TurningBleOff(State.BLE_TURNING_OFF)
    private val on = On(State.ON)
    private val off = Off(State.OFF)
    private val bleOn = BleOn(State.BLE_ON)

    var state = State.OFF
        internal set

    private var prevState = State.OFF

    init {
        addState(on)
        addState(bleOn)
        addState(off)
        addState(turningOn)
        addState(turningOff)
        addState(turningBleOn)
        addState(turningBleOff)
        setInitialState(off)
        start()
    }

    private fun messageString(message: Int) =
        when (message) {
            BLE_TURN_ON -> "BLE_TURN_ON"
            USER_TURN_ON -> "USER_TURN_ON"
            BREDR_STARTED -> "BREDR_STARTED"
            BLE_STARTED -> "BLE_STARTED"
            USER_TURN_OFF -> "USER_TURN_OFF"
            BLE_TURN_OFF -> "BLE_TURN_OFF"
            BLE_STOPPED -> "BLE_STOPPED"
            BREDR_STOPPED -> "BREDR_STOPPED"
            BLE_START_TIMEOUT -> "BLE_START_TIMEOUT"
            BLE_STOP_TIMEOUT -> "BLE_STOP_TIMEOUT"
            BREDR_START_TIMEOUT -> "BREDR_START_TIMEOUT"
            BREDR_STOP_TIMEOUT -> "BREDR_STOP_TIMEOUT"
            else -> "Unknown message ($message)"
        }

    fun doQuit() {
        quitNow()
    }

    private fun cleanup() {
        adapterService = null
    }

    override fun onQuitting() {
        cleanup()
    }

    override fun getLogRecString(msg: Message) = messageString(msg.what)

    private abstract inner class BaseAdapterState(private val stateValue: Int) :
        com.android.internal.util.State() {

        private fun isStableState(state: Int) =
            when (state) {
                State.ON,
                State.OFF,
                State.BLE_ON -> true
                else -> false
            }

        override fun enter() {
            infoLog("State entered")
            state = stateValue
            if (isStableState(prevState)) {
                // The SystemServer initiates transitions *only* from stable states.
                // AdapterStates notifies only when a transition originates from a non-stable state.
                // The destination state may not be stable (ex: TURNING_OFF -> BLE_TURNING_OFF).
                return
            }
            adapterService?.updateAdapterState(prevState, state)
        }

        override fun exit() {
            prevState = state
        }

        fun infoLog(msg: String) {
            Log.i(TAG, "${State.`$`.toString(stateValue)} : $msg")
        }

        fun errorLog(msg: String) {
            Log.e(TAG, "${State.`$`.toString(stateValue)} : $msg")
        }
    }

    private inner class Off(state: Int) : BaseAdapterState(state) {
        override fun enter() {
            super.enter()
            if (prevState == State.BLE_TURNING_OFF) {
                adapterService?.cleanup()
            }
        }

        override fun processMessage(msg: Message): Boolean {
            return when (msg.what) {
                BLE_TURN_ON -> {
                    transitionTo(turningBleOn)
                    true
                }
                else -> {
                    infoLog("Unhandled message - ${messageString(msg.what)}")
                    false
                }
            }
        }
    }

    private inner class BleOn(state: Int) : BaseAdapterState(state) {
        override fun processMessage(msg: Message): Boolean {
            return when (msg.what) {
                USER_TURN_ON -> {
                    transitionTo(turningOn)
                    true
                }
                BLE_TURN_OFF -> {
                    transitionTo(turningBleOff)
                    true
                }
                else -> {
                    infoLog("Unhandled message - ${messageString(msg.what)}")
                    false
                }
            }
        }
    }

    private inner class On(state: Int) : BaseAdapterState(state) {
        override fun processMessage(msg: Message): Boolean {
            return when (msg.what) {
                USER_TURN_OFF -> {
                    transitionTo(turningOff)
                    true
                }
                else -> {
                    infoLog("Unhandled message - ${messageString(msg.what)}")
                    false
                }
            }
        }
    }

    private inner class TurningBleOn(state: Int) : BaseAdapterState(state) {
        override fun enter() {
            super.enter()
            Log.d(TAG, "Start Timeout Delay: ${BLE_START_TIMEOUT_DELAY}ms")
            sendMessageDelayed(BLE_START_TIMEOUT, BLE_START_TIMEOUT_DELAY.toLong())
            adapterService?.bringUpBle()
        }

        override fun exit() {
            removeMessages(BLE_START_TIMEOUT)
            super.exit()
        }

        override fun processMessage(msg: Message): Boolean {
            return when (msg.what) {
                BLE_STARTED -> {
                    transitionTo(bleOn)
                    true
                }
                BLE_START_TIMEOUT -> {
                    errorLog(messageString(msg.what))
                    transitionTo(turningBleOff)
                    true
                }
                else -> {
                    infoLog("Unhandled message - ${messageString(msg.what)}")
                    false
                }
            }
        }
    }

    private inner class TurningOn(state: Int) : BaseAdapterState(state) {
        override fun enter() {
            super.enter()
            sendMessageDelayed(BREDR_START_TIMEOUT, BREDR_START_TIMEOUT_DELAY.toLong())
            adapterService?.startProfileServices()
        }

        override fun exit() {
            removeMessages(BREDR_START_TIMEOUT)
            super.exit()
        }

        override fun processMessage(msg: Message): Boolean {
            return when (msg.what) {
                BREDR_STARTED -> {
                    transitionTo(on)
                    true
                }
                BREDR_START_TIMEOUT -> {
                    errorLog(messageString(msg.what))
                    transitionTo(turningOff)
                    true
                }
                else -> {
                    infoLog("Unhandled message - ${messageString(msg.what)}")
                    false
                }
            }
        }
    }

    private inner class TurningOff(state: Int) : BaseAdapterState(state) {
        override fun enter() {
            super.enter()
            sendMessageDelayed(BREDR_STOP_TIMEOUT, BREDR_STOP_TIMEOUT_DELAY.toLong())
            adapterService?.stopProfileServices()
        }

        override fun exit() {
            removeMessages(BREDR_STOP_TIMEOUT)
            adapterService?.let {
                Log.i(TAG, "Disconnecting all ACLs with BREDR Stopped")
                it.disconnectAllAcls()
            }
            super.exit()
        }

        override fun processMessage(msg: Message): Boolean {
            return when (msg.what) {
                BREDR_STOPPED -> {
                    transitionTo(turningBleOff)
                    true
                }
                BREDR_STOP_TIMEOUT -> {
                    errorLog(messageString(msg.what))
                    transitionTo(turningBleOff)
                    true
                }
                else -> {
                    infoLog("Unhandled message - ${messageString(msg.what)}")
                    false
                }
            }
        }
    }

    private inner class TurningBleOff(state: Int) : BaseAdapterState(state) {
        override fun enter() {
            super.enter()
            Log.d(TAG, "Stop Timeout Delay: ${BLE_STOP_TIMEOUT_DELAY}ms")
            sendMessageDelayed(BLE_STOP_TIMEOUT, BLE_STOP_TIMEOUT_DELAY.toLong())
            adapterService?.bringDownBle()
        }

        override fun exit() {
            removeMessages(BLE_STOP_TIMEOUT)
            super.exit()
        }

        override fun processMessage(msg: Message): Boolean {
            return when (msg.what) {
                BLE_STOPPED -> {
                    transitionTo(off)
                    true
                }
                BLE_STOP_TIMEOUT -> {
                    errorLog(messageString(msg.what))
                    transitionTo(off)
                    true
                }
                else -> {
                    infoLog("Unhandled message - ${messageString(msg.what)}")
                    false
                }
            }
        }
    }
}
