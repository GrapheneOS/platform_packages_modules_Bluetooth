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

import android.Manifest.permission.BLUETOOTH_CONNECT
import android.bluetooth.BluetoothClass
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothDevice.ADDRESS_TYPE_PUBLIC
import android.bluetooth.BluetoothDevice.BATTERY_LEVEL_UNKNOWN
import android.bluetooth.BluetoothDevice.BOND_BONDED
import android.bluetooth.BluetoothDevice.BOND_BONDING
import android.bluetooth.BluetoothDevice.BOND_NONE
import android.bluetooth.BluetoothDevice.ENCRYPTION_ALGORITHM_AES
import android.bluetooth.BluetoothDevice.TRANSPORT_AUTO
import android.bluetooth.BluetoothDevice.TRANSPORT_BREDR
import android.bluetooth.BluetoothDevice.TRANSPORT_LE
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothSinkAudioPolicy
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.BluetoothUuid
import android.bluetooth.IBluetoothTakCallback
import android.bluetooth.TakStatus
import android.companion.CompanionDeviceManager
import android.content.Intent
import android.content.pm.PackageManager
import android.os.ParcelUuid
import androidx.test.filters.SmallTest
import com.android.bluetooth.BluetoothDeviceEventLogger
import com.android.bluetooth.TestLooper
import com.android.bluetooth.TestUtils
import com.android.bluetooth.Util
import com.android.tests.bluetooth.BluetoothTestRunner
import com.android.tests.bluetooth.MockitoRule
import com.google.common.truth.Truth.assertThat
import java.nio.charset.StandardCharsets
import java.util.Optional
import java.util.UUID
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.Mock
import org.mockito.Mockito.doReturn
import org.mockito.Mockito.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.eq
import org.mockito.kotlin.whenever

@SmallTest
@RunWith(BluetoothTestRunner::class)
class DevicePropertiesTest {
    @get:Rule val mockitoRule = MockitoRule()

    @Mock private lateinit var adapterService: AdapterService
    @Mock private lateinit var bondingLogger: BluetoothDeviceEventLogger
    @Mock private lateinit var packageManager: PackageManager
    @Mock private lateinit var takCallback: IBluetoothTakCallback

    private lateinit var remoteDevices: RemoteDevices
    private lateinit var deviceProperties: DeviceProperties
    private lateinit var testLooper: TestLooper

    private val device: BluetoothDevice = TestUtils.getTestDevice(43)

    @Before
    fun setUp() {
        testLooper = TestLooper()

        TestUtils.mockGetBluetoothManager(adapterService)
        TestUtils.mockGetSystemService(adapterService, CompanionDeviceManager::class.java)
        doReturn(packageManager).whenever(adapterService).packageManager
        doReturn(bondingLogger).whenever(adapterService).getBondingLogger()

        remoteDevices = RemoteDevices(adapterService, testLooper.looper)
        deviceProperties =
            remoteDevices.addDeviceProperties(
                Util.getBytesFromAddress(device.address),
                ADDRESS_TYPE_PUBLIC,
            )
    }

    @Test
    fun testName() {
        assertThat(deviceProperties.getName()).isNull()

        val testName = "Test_Bluetooth_Device"
        deviceProperties.setName(testName)

        assertThat(deviceProperties.getName()).isEqualTo(testName)
        val intentCaptor = argumentCaptor<Intent>()
        verify(adapterService).sendBroadcast(intentCaptor.capture(), eq(BLUETOOTH_CONNECT), any())
        assertThat(intentCaptor.firstValue.action).isEqualTo(BluetoothDevice.ACTION_NAME_CHANGED)
        assertThat(
                intentCaptor.firstValue.getParcelableExtra(
                    BluetoothDevice.EXTRA_DEVICE,
                    BluetoothDevice::class.java,
                )
            )
            .isEqualTo(device)
        assertThat(intentCaptor.firstValue.getStringExtra(BluetoothDevice.EXTRA_NAME))
            .isEqualTo(testName)
    }

    @Test
    fun testIdentityAddress() {
        assertThat(deviceProperties.getIdentityAddress())
            .isEqualTo(DeviceProperties.UNKNOWN_ADDRESS)

        val identityAddr = "00:11:22:33:44:55"
        deviceProperties.setIdentityAddress(identityAddr, ADDRESS_TYPE_PUBLIC)

        val result = deviceProperties.getIdentityAddress()
        assertThat(result.address).isEqualTo(identityAddr)
        assertThat(result.addressType).isEqualTo(ADDRESS_TYPE_PUBLIC)
    }

    @Test
    fun testConsolidated() {
        assertThat(deviceProperties.isConsolidated()).isFalse()

        deviceProperties.setIsConsolidated(true)
        assertThat(deviceProperties.isConsolidated()).isTrue()
    }

    @Test
    fun testBluetoothClass() {
        assertThat(deviceProperties.getBluetoothClass())
            .isEqualTo(BluetoothClass.Device.Major.UNCATEGORIZED)

        val testClass = BluetoothClass.Device.PHONE_SMART
        deviceProperties.setBluetoothClass(testClass)
        assertThat(deviceProperties.getBluetoothClass()).isEqualTo(testClass)
    }

    @Test
    fun testLeAppearance() {
        assertThat(deviceProperties.getLeAppearance()).isEqualTo(0)

        deviceProperties.setLeAppearance(0x0080)
        assertThat(deviceProperties.getLeAppearance()).isEqualTo(0x0080)
    }

    @Test
    fun testConnectionState() {
        assertThat(deviceProperties.getConnectionHandle(TRANSPORT_AUTO))
            .isEqualTo(BluetoothDevice.ERROR)
        assertThat(deviceProperties.getConnectionHandle(TRANSPORT_BREDR))
            .isEqualTo(BluetoothDevice.ERROR)
        assertThat(deviceProperties.getConnectionHandle(TRANSPORT_LE))
            .isEqualTo(BluetoothDevice.ERROR)

        deviceProperties.setConnected(TRANSPORT_BREDR, 100)
        assertThat(deviceProperties.getConnectionHandle(TRANSPORT_BREDR)).isEqualTo(100)

        deviceProperties.setConnected(TRANSPORT_LE, 200)
        assertThat(deviceProperties.getConnectionHandle(TRANSPORT_LE)).isEqualTo(200)

        deviceProperties.setDisconnected(TRANSPORT_BREDR)
        assertThat(deviceProperties.getConnectionHandle(TRANSPORT_BREDR))
            .isEqualTo(BluetoothDevice.ERROR)
        assertThat(deviceProperties.getConnectionHandle(TRANSPORT_LE)).isEqualTo(200)
    }

    @Test
    fun testBondStatus() {
        assertThat(deviceProperties.getBondStatus(TRANSPORT_BREDR)).isNull()

        deviceProperties.setBondStatus(TRANSPORT_BREDR, 1, 2)
        val status = deviceProperties.getBondStatus(TRANSPORT_BREDR)
        assertThat(status).isNotNull()
        assertThat(status!!.pairingAlgorithm).isEqualTo(1)
        assertThat(status.pairingVariant).isEqualTo(2)

        val resetStatus = deviceProperties.resetBondStatus(TRANSPORT_BREDR)
        assertThat(resetStatus).isEqualTo(status)
        assertThat(deviceProperties.getBondStatus(TRANSPORT_BREDR)).isNull()
    }

    @Test
    fun testEncryptionStatus() {
        // Not connected yet, setEncryptionStatus should ignore
        deviceProperties.setEncryptionStatus(TRANSPORT_BREDR, 16, ENCRYPTION_ALGORITHM_AES)
        assertThat(deviceProperties.getEncryptionStatus(TRANSPORT_BREDR)).isNull()

        deviceProperties.setConnected(TRANSPORT_BREDR, 10)
        deviceProperties.setEncryptionStatus(TRANSPORT_BREDR, 16, ENCRYPTION_ALGORITHM_AES)

        val encStatus = deviceProperties.getEncryptionStatus(TRANSPORT_BREDR)
        assertThat(encStatus).isNotNull()
        assertThat(encStatus!!.keySize).isEqualTo(16)
        assertThat(encStatus.algorithm).isEqualTo(ENCRYPTION_ALGORITHM_AES)

        // Reset encryption status by passing invalid values
        deviceProperties.setEncryptionStatus(TRANSPORT_BREDR, 0, 0)
        assertThat(deviceProperties.getEncryptionStatus(TRANSPORT_BREDR)).isNull()
    }

    @Test
    fun testLeTakSession() {
        val takStatus = TakStatus(ParcelUuid(UUID.randomUUID()), 1, BluetoothStatusCodes.SUCCESS)
        val session = DeviceProperties.TakSession(takStatus, takCallback)

        // When LE not connected, setLeTakSession is ignored
        deviceProperties.setLeTakSession(session)
        assertThat(deviceProperties.getLeTakSession()).isNull()

        deviceProperties.setConnected(TRANSPORT_LE, 20)
        deviceProperties.setLeTakSession(session)
        assertThat(deviceProperties.getLeTakSession()).isEqualTo(session)
    }

    @Test
    fun testUuids() {
        val bredrUuids = arrayOf(BluetoothUuid.A2DP_SINK)
        val leUuids = arrayOf(BluetoothUuid.LE_AUDIO, BluetoothUuid.A2DP_SINK)
        val eirUuids = arrayOf(BluetoothUuid.HSP)
        val adUuids = arrayOf(BluetoothUuid.HFP)

        deviceProperties.setUuidsBrEdr(bredrUuids)
        deviceProperties.setUuidsLe(leUuids)
        deviceProperties.setUuidsFromExtendedInquiryResponse(eirUuids)
        deviceProperties.setUuidsFromLeAdvertisingData(adUuids)

        assertThat(deviceProperties.getUuidsBrEdr()).isEqualTo(bredrUuids)
        assertThat(deviceProperties.getUuidsLe()).isEqualTo(leUuids)
        assertThat(deviceProperties.getUuidsFromExtendedInquiryResponse()).isEqualTo(eirUuids)
        assertThat(deviceProperties.getUuidsFromLeAdvertisingData()).isEqualTo(adUuids)

        // getUuids() should combine and deduplicate BR/EDR and LE UUIDs
        val combined = deviceProperties.getUuids()
        assertThat(combined).isNotNull()
        assertThat(combined!!.toList())
            .containsExactly(BluetoothUuid.A2DP_SINK, BluetoothUuid.LE_AUDIO)
    }

    @Test
    fun testDiscoveryResultTypeAndRssiAndDeviceType() {
        deviceProperties.setDiscoveryResultType(BluetoothDevice.DEVICE_TYPE_LE)
        assertThat(deviceProperties.getDiscoveryResultType())
            .isEqualTo(BluetoothDevice.DEVICE_TYPE_LE)

        deviceProperties.setRssi((-50).toShort())
        assertThat(deviceProperties.getRssi()).isEqualTo((-50).toShort())

        deviceProperties.setDeviceType(BluetoothDevice.DEVICE_TYPE_DUAL)
        assertThat(deviceProperties.getDeviceType()).isEqualTo(BluetoothDevice.DEVICE_TYPE_DUAL)
    }

    @Test
    fun testAlias() {
        assertThat(deviceProperties.getAlias()).isNull()

        val alias = "My_Device_Alias"
        deviceProperties.setAlias(alias)

        assertThat(deviceProperties.getAlias()).isEqualTo(alias)
        val intentCaptor = argumentCaptor<Intent>()
        verify(adapterService).sendBroadcast(intentCaptor.capture(), eq(BLUETOOTH_CONNECT), any())
        assertThat(intentCaptor.firstValue.action).isEqualTo(BluetoothDevice.ACTION_ALIAS_CHANGED)
        assertThat(
                intentCaptor.firstValue.getParcelableExtra(
                    BluetoothDevice.EXTRA_DEVICE,
                    BluetoothDevice::class.java,
                )
            )
            .isEqualTo(device)
        assertThat(intentCaptor.firstValue.getStringExtra(BluetoothDevice.EXTRA_NAME))
            .isEqualTo(alias)
    }

    @Test
    fun testBondStateAndInitiator() {
        assertThat(deviceProperties.getBondState()).isEqualTo(BOND_NONE)
        assertThat(deviceProperties.isBonding()).isFalse()
        assertThat(deviceProperties.isBondingOrBonded()).isFalse()

        deviceProperties.setBondState(BOND_BONDING)
        assertThat(deviceProperties.getBondState()).isEqualTo(BOND_BONDING)
        assertThat(deviceProperties.isBonding()).isTrue()
        assertThat(deviceProperties.isBondingOrBonded()).isTrue()

        deviceProperties.setBondingInitiatedLocally(true)
        assertThat(deviceProperties.getBondingInitiator())
            .isEqualTo(DeviceProperties.BONDING_INITIATOR_LOCAL)
        assertThat(deviceProperties.isBondingInitiatedLocally()).isTrue()

        // Transition to BONDED should preserve local initiator
        deviceProperties.setBondState(BOND_BONDED)
        assertThat(deviceProperties.getBondState()).isEqualTo(BOND_BONDED)
        assertThat(deviceProperties.isBondingOrBonded()).isTrue()
        assertThat(deviceProperties.getIdentityAddress().address).isEqualTo(device.address)

        // Setting bond state to BOND_NONE should clear UUIDs and alias
        deviceProperties.setUuidsBrEdr(arrayOf(BluetoothUuid.A2DP_SINK))
        deviceProperties.setUuidsLe(arrayOf(BluetoothUuid.LE_AUDIO))
        deviceProperties.setAlias("TestAlias")
        deviceProperties.setBondState(BOND_NONE)
        assertThat(deviceProperties.getUuidsBrEdr()).isNull()
        assertThat(deviceProperties.getUuidsLe()).isNull()
        assertThat(deviceProperties.getAlias()).isNull()
    }

    @Test
    fun testBatteryLevel() {
        assertThat(deviceProperties.getBatteryLevel()).isEqualTo(BATTERY_LEVEL_UNKNOWN)
        assertThat(deviceProperties.isHfpBatteryIndicatorEnabled()).isFalse()

        deviceProperties.setHfpBatteryIndicatorStatus(true)
        assertThat(deviceProperties.isHfpBatteryIndicatorEnabled()).isTrue()

        deviceProperties.setBatteryLevelFromHfp(50)
        assertThat(deviceProperties.getBatteryLevel()).isEqualTo(50)

        deviceProperties.setBatteryLevelFromBatteryService(80)
        assertThat(deviceProperties.getBatteryLevel()).isEqualTo(80)
    }

    @Test
    fun testIsCoordinatedSetMember() {
        Config.setProfileEnabled(BluetoothProfile.CSIP_SET_COORDINATOR, true)
        deviceProperties.setIsCoordinatedSetMember(true)
        assertThat(deviceProperties.isCoordinatedSetMember()).isTrue()
    }

    @Test
    fun testIsCoordinatedSetMemberAsLeAudioDisabled() {
        Config.setProfileEnabled(BluetoothProfile.CSIP_SET_COORDINATOR, false)
        deviceProperties.setIsCoordinatedSetMember(true)
        assertThat(deviceProperties.isCoordinatedSetMember()).isFalse()
    }

    @Test
    fun testAshaCapabilityAndHiSyncId() {
        deviceProperties.setAshaCapability(1)
        assertThat(deviceProperties.getAshaCapability()).isEqualTo(1)

        deviceProperties.setAshaTruncatedHiSyncId(12345)
        assertThat(deviceProperties.getAshaTruncatedHiSyncId()).isEqualTo(12345)
    }

    @Test
    fun testSetGetHfAudioPolicyForRemoteAg() {
        val policies =
            BluetoothSinkAudioPolicy.Builder()
                .setCallEstablishPolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                .setActiveDevicePolicyAfterConnection(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                .setInBandRingtonePolicy(BluetoothSinkAudioPolicy.POLICY_ALLOWED)
                .build()
        deviceProperties.setHfAudioPolicyForRemoteAg(policies)

        assertThat(deviceProperties.getHfAudioPolicyForRemoteAg()).isEqualTo(policies)
    }

    @Test
    fun testModelName() {
        assertThat(deviceProperties.getModelName()).isNull()

        val modelName = "TestModel123"
        deviceProperties.setModelName(modelName)

        assertThat(deviceProperties.getModelName()).isEqualTo(modelName)
        verify(adapterService)
            .setMetadata(
                any(),
                eq(BluetoothDevice.METADATA_MODEL_NAME),
                eq(modelName.toByteArray(StandardCharsets.UTF_8)),
            )
    }

    @Test
    fun testOnHeadDetection() {
        assertThat(deviceProperties.getOnHeadDetectionEnabledState())
            .isEqualTo(BluetoothDevice.ON_HEAD_DETECTION_ENABLED_STATE_UNKNOWN)
        assertThat(deviceProperties.getOnHeadDetectionState())
            .isEqualTo(BluetoothDevice.ON_HEAD_DETECTION_STATE_UNKNOWN)

        deviceProperties.setOnHeadDetectionEnabledState(
            BluetoothDevice.ON_HEAD_DETECTION_ENABLED_STATE_ENABLED
        )
        assertThat(deviceProperties.getOnHeadDetectionEnabledState())
            .isEqualTo(BluetoothDevice.ON_HEAD_DETECTION_ENABLED_STATE_ENABLED)

        deviceProperties.setOnHeadDetectionState(BluetoothDevice.ON_HEAD_DETECTION_STATE_ON_HEAD)
        assertThat(deviceProperties.getOnHeadDetectionState())
            .isEqualTo(BluetoothDevice.ON_HEAD_DETECTION_STATE_ON_HEAD)
    }

    @Test
    fun testPackagesLruCache() {
        assertThat(deviceProperties.getPackages()).isEmpty()

        deviceProperties.addPackage("pkg1")
        deviceProperties.addPackage("pkg2")
        deviceProperties.addPackage("pkg3")
        deviceProperties.addPackage("pkg4")
        deviceProperties.addPackage("pkg5") // Max size is 4, pkg1 should be evicted

        val packages = deviceProperties.getPackages()
        assertThat(packages.toList()).containsExactly("pkg2", "pkg3", "pkg4", "pkg5").inOrder()
    }

    @Test
    fun testLastBondLossReasonAndInitiator() {
        val reason = Optional.of(BluetoothDevice.UNBOND_REASON_REMOTE_DEVICE_DOWN)
        deviceProperties.setLastBondLossReason(reason)
        assertThat(deviceProperties.getLastBondLossReason()).isEqualTo(reason)

        val initiator = Optional.of(DeviceProperties.BONDING_INITIATOR_LOCAL)
        deviceProperties.setLastBondedInitiator(initiator)
        assertThat(deviceProperties.getLastBondedInitiator()).isEqualTo(initiator)
    }

    @Test
    fun testToString() {
        val str = deviceProperties.toString()
        assertThat(str).isNotEmpty()
        assertThat(str).contains(Util.addressTypeToString(device.addressType))
    }
}
