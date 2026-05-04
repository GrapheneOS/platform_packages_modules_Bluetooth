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
import android.platform.test.annotations.EnableFlags
import android.platform.test.flag.junit.SetFlagsRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.android.bluetooth.flags.Flags
import com.google.common.truth.Truth.assertThat
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class BluetoothLeBroadcastSinkSyncStatusTest {

    @get:Rule val setFlagsRule = SetFlagsRule()

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_BROADCAST_SINK_FEATURE)
    fun testCreateAndGetters() {
        val syncStatus =
            BluetoothLeBroadcastSinkSyncStatus(
                BROADCAST_ID,
                PA_STATE_SYNCED,
                BIG_STATE_SYNCED,
                CHANNEL_SYNC_STATES,
            )

        assertThat(syncStatus.broadcastId).isEqualTo(BROADCAST_ID)
        assertThat(syncStatus.paSyncState).isEqualTo(PA_STATE_SYNCED)
        assertThat(syncStatus.bigSyncState).isEqualTo(BIG_STATE_SYNCED)
        assertThat(syncStatus.channelSyncStates).isEqualTo(CHANNEL_SYNC_STATES)
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_BROADCAST_SINK_FEATURE)
    fun testParceling() {
        val state =
            BluetoothLeBroadcastSinkSyncStatus(
                BROADCAST_ID,
                PA_STATE_SYNCED,
                BIG_STATE_SYNCED,
                CHANNEL_SYNC_STATES,
            )

        val innerParcel = state.parcel
        assertThat(innerParcel.describeContents()).isEqualTo(0)

        val parcel = Parcel.obtain()
        try {
            innerParcel.writeToParcel(parcel, 0)
            parcel.setDataPosition(0)

            val createdFromParcel =
                BluetoothLeBroadcastSinkSyncStatus.InnerParcel.CREATOR.createFromParcel(parcel)
            assertThat(createdFromParcel).isNotNull()

            // fromParcel is package-private, so we use reflection to test it
            val fromParcelMethod =
                BluetoothLeBroadcastSinkSyncStatus::class
                    .java
                    .getDeclaredMethod(
                        "fromParcel",
                        BluetoothLeBroadcastSinkSyncStatus.InnerParcel::class.java,
                    )
            fromParcelMethod.isAccessible = true
            val unparceledSyncStatus =
                fromParcelMethod.invoke(null, createdFromParcel)
                    as BluetoothLeBroadcastSinkSyncStatus

            assertThat(unparceledSyncStatus.broadcastId).isEqualTo(BROADCAST_ID)
            assertThat(unparceledSyncStatus.paSyncState).isEqualTo(PA_STATE_SYNCED)
            assertThat(unparceledSyncStatus.bigSyncState).isEqualTo(BIG_STATE_SYNCED)
            assertThat(unparceledSyncStatus.channelSyncStates).isEqualTo(CHANNEL_SYNC_STATES)
        } finally {
            parcel.recycle()
        }
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_BROADCAST_SINK_FEATURE)
    fun testFromParcel_withNull() {
        val fromParcelMethod =
            BluetoothLeBroadcastSinkSyncStatus::class
                .java
                .getDeclaredMethod(
                    "fromParcel",
                    BluetoothLeBroadcastSinkSyncStatus.InnerParcel::class.java,
                )
        fromParcelMethod.isAccessible = true
        val unparceledSyncStatus = fromParcelMethod.invoke(null, null)

        assertThat(unparceledSyncStatus).isNull()
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_BROADCAST_SINK_FEATURE)
    fun testEqualsAndHashCode() {
        val newBroadcastId = 99999

        val syncStatus1 =
            BluetoothLeBroadcastSinkSyncStatus(
                BROADCAST_ID,
                PA_STATE_SYNCED,
                BIG_STATE_SYNCED,
                CHANNEL_SYNC_STATES,
            )
        val syncStatus2 =
            BluetoothLeBroadcastSinkSyncStatus(
                BROADCAST_ID,
                PA_STATE_SYNCED,
                BIG_STATE_SYNCED,
                CHANNEL_SYNC_STATES,
            )
        val syncStatusDifferentBroadcastId =
            BluetoothLeBroadcastSinkSyncStatus(
                newBroadcastId,
                PA_STATE_SYNCED,
                BIG_STATE_SYNCED,
                CHANNEL_SYNC_STATES,
            )

        val syncStatusDifferentPaSyncState =
            BluetoothLeBroadcastSinkSyncStatus(
                BROADCAST_ID,
                BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_SYNCING,
                BIG_STATE_SYNCED,
                CHANNEL_SYNC_STATES,
            )
        val syncStatusDifferentBigSyncState =
            BluetoothLeBroadcastSinkSyncStatus(
                BROADCAST_ID,
                PA_STATE_SYNCED,
                BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_SYNCING,
                CHANNEL_SYNC_STATES,
            )
        val syncStatusDifferentChannelSyncStates =
            BluetoothLeBroadcastSinkSyncStatus(
                BROADCAST_ID,
                PA_STATE_SYNCED,
                BIG_STATE_SYNCED,
                0x1L,
            )

        // Test equals
        assertThat(syncStatus1).isEqualTo(syncStatus2)
        assertThat(syncStatus1).isNotEqualTo(syncStatusDifferentBroadcastId)
        assertThat(syncStatus1).isNotEqualTo(syncStatusDifferentPaSyncState)
        assertThat(syncStatus1).isNotEqualTo(syncStatusDifferentBigSyncState)
        assertThat(syncStatus1).isNotEqualTo(syncStatusDifferentChannelSyncStates)

        // Test hashCode
        assertThat(syncStatus1.hashCode()).isEqualTo(syncStatus2.hashCode())
        assertThat(syncStatus1.hashCode()).isNotEqualTo(syncStatusDifferentBroadcastId.hashCode())
        assertThat(syncStatus1.hashCode()).isNotEqualTo(syncStatusDifferentPaSyncState.hashCode())
        assertThat(syncStatus1.hashCode()).isNotEqualTo(syncStatusDifferentBigSyncState.hashCode())
        assertThat(syncStatus1.hashCode())
            .isNotEqualTo(syncStatusDifferentChannelSyncStates.hashCode())
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_BROADCAST_SINK_FEATURE)
    fun testToString() {
        val syncStatus =
            BluetoothLeBroadcastSinkSyncStatus(
                BROADCAST_ID,
                PA_STATE_SYNCED,
                BIG_STATE_SYNCED,
                CHANNEL_SYNC_STATES,
            )
        val syncStatusString = syncStatus.toString()

        assertThat(syncStatusString).contains(BROADCAST_ID.toString())
        assertThat(syncStatusString).contains(PA_STATE_SYNCED.toString())
        assertThat(syncStatusString).contains(BIG_STATE_SYNCED.toString())
        assertThat(syncStatusString).contains(CHANNEL_SYNC_STATES.toString())
    }

    @Test
    @EnableFlags(Flags.FLAG_LEAUDIO_BROADCAST_SINK_FEATURE)
    fun testConstants() {
        assertThat(BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_IDLE).isEqualTo(0)
        assertThat(BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_SYNCING).isEqualTo(1)
        assertThat(BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_SYNCED).isEqualTo(2)

        assertThat(BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_IDLE).isEqualTo(0)
        assertThat(BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_SYNCING).isEqualTo(1)
        assertThat(BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_SYNCED).isEqualTo(2)
        assertThat(BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_LEAVING).isEqualTo(3)
        assertThat(BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_UPDATING).isEqualTo(4)
    }

    private companion object {
        const val BROADCAST_ID = 12345
        const val PA_STATE_SYNCED = BluetoothLeBroadcastSinkSyncStatus.SINK_PA_STATE_SYNCED
        const val BIG_STATE_SYNCED = BluetoothLeBroadcastSinkSyncStatus.SINK_BIG_STATE_SYNCED
        val CHANNEL_SYNC_STATES = 0b111L
    }
}
