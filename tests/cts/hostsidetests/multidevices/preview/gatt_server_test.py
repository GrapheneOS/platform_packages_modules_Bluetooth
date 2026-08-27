# Copyright 2026 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Integration tests for GATT Server profile."""

import asyncio
import enum

from bumble import att
from bumble import gatt
from bumble import gatt_client
from bumble import hci
import bumble.core
import bumble.device
from bumble.profiles import gatt_service
from mobly import signals
from mobly import test_runner
from typing_extensions import override

from navi.tests import navi_test_base
from navi.utils import android_constants
from navi.utils import bl4a_api
from navi.utils import bluetooth_constants
from navi.utils import constants

_DEFAULT_STEP_TIMEOUT_SECONDS = 20.0
_Property = android_constants.GattCharacteristicProperty
_Permission = android_constants.GattCharacteristicPermission
_CCCD_UUID = (
    bluetooth_constants.BluetoothAssignedUuid.CLIENT_CHARACTERISTIC_CONFIGURATION_DESCRIPTOR
)


@enum.unique
class _Variant(enum.Enum):
  """An enumeration representing connection security mode."""

  SECURE = "secure"
  INSECURE = "insecure"


class GattServerTest(navi_test_base.TwoDevicesTestBase):

  dut_gatt_server: bl4a_api.GattServer
  dut_advertiser: bl4a_api.LegacyAdvertiser

  # Dummy UUIDs
  _ADD_SERVICE_UUID = "11111111-1111-1111-1111-111111111111"
  _ADD_CHAR_UUID = "22222222-2222-2222-2222-222222222222"
  _READ_SERVICE_UUID = "33333333-3333-3333-3333-333333333333"
  _READ_CHAR_UUID = "44444444-4444-4444-4444-444444444444"
  _WRITE_SERVICE_UUID = "55555555-5555-5555-5555-555555555555"
  _WRITE_CHAR_UUID = "66666666-6666-6666-6666-666666666666"
  _SUB_SERVICE_UUID = "77777777-7777-7777-7777-777777777777"
  _SUB_CHAR_UUID = "88888888-8888-8888-8888-888888888888"
  _ENC_SERVICE_UUID = "99999999-9999-9999-9999-999999999999"
  _ENC_CHAR_UUID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
  _MTU_SERVICE_UUID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
  _MTU_CHAR_UUID = "cccccccc-cccc-cccc-cccc-cccccccccccc"
  _RELIABLE_SERVICE_UUID = "dddddddd-dddd-dddd-dddd-dddddddddddd"
  _RELIABLE_CHAR_UUID = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
  _DESC_SERVICE_UUID = "f0000000-0000-0000-0000-000000000000"
  _DESC_CHAR_UUID = "f0000000-0000-0000-0000-000000000001"
  _DESC_UUID = "f0000000-0000-0000-0000-000000000002"
  _PERM_SERVICE_UUID = "f1000000-0000-0000-0000-000000000000"
  _PERM_WRITE_ONLY_CHAR_UUID = "f1000000-0000-0000-0000-000000000001"
  _PERM_READ_ONLY_CHAR_UUID = "f1000000-0000-0000-0000-000000000002"
  _PERM_CONTAINER_CHAR_UUID = "f1000000-0000-0000-0000-000000000005"
  _PERM_WRITE_ONLY_DESC_UUID = "f1000000-0000-0000-0000-000000000003"
  _PERM_READ_ONLY_DESC_UUID = "f1000000-0000-0000-0000-000000000004"
  _SC_SERVICE_UUID = "f2000000-0000-0000-0000-000000000000"
  _SC_CHAR_UUID = "f2000000-0000-0000-0000-000000000001"

  @override
  async def async_setup_class(self) -> None:
    await super().async_setup_class()
    if self.dut.getprop(android_constants.Property.GATT_ENABLED) != "true":
      raise signals.TestAbortClass("GATT is not enabled on DUT.")

  @override
  async def async_setup_test(self) -> None:
    await super().async_setup_test()
    self.logger.info("[DUT] Open GATT server.")
    self.dut_gatt_server = self.dut.bl4a.create_gatt_server()
    self.test_case_context.push(self.dut_gatt_server)

    self.logger.info("[DUT] Start legacy advertising.")
    self.dut_advertiser = await self.dut.bl4a.start_legacy_advertiser(
        bl4a_api.LegacyAdvertiseSettings(
            own_address_type=android_constants.AddressTypeStatus.PUBLIC,
            advertise_mode=android_constants.LegacyAdvertiseMode.LOW_LATENCY,
        ),
    )
    self.test_case_context.push(self.dut_advertiser)

  async def _make_le_connection(self) -> bumble.device.Connection:
    """Connect to DUT over LE transport and return the connection."""
    ref_dut_acl = await self.ref.device.connect(
        f"{self.dut.address}/P",
        transport=bumble.core.BT_LE_TRANSPORT,
        timeout=_DEFAULT_STEP_TIMEOUT_SECONDS,
        own_address_type=hci.OwnAddressType.RANDOM,
    )
    try:
      async with self.assert_not_timeout(_DEFAULT_STEP_TIMEOUT_SECONDS):
        await ref_dut_acl.get_remote_le_features()
    except Exception as e:
      self.logger.warning("Failed to verify connection, disconnecting: %s", e)
      await ref_dut_acl.disconnect()
      raise e

    self.test_case_context.push_async_callback(ref_dut_acl.disconnect)
    return ref_dut_acl

  async def _setup_gatt_services(self) -> None:
    """Configures and adds all required services to the DUT GATT server."""
    self.logger.info("[DUT] Add all services to GATT server.")
    # TODO: b/551910700 - Declare services at the top of the class, and add them
    # in test setup phase to make each test case independent.
    services = [
        bl4a_api.GattService(
            uuid=self._ADD_SERVICE_UUID,
            characteristics=[
                bl4a_api.GattCharacteristic(
                    uuid=self._ADD_CHAR_UUID,
                    properties=_Property.READ,
                    permissions=_Permission.READ,
                )
            ],
        ),
        bl4a_api.GattService(
            uuid=self._READ_SERVICE_UUID,
            characteristics=[
                bl4a_api.GattCharacteristic(
                    uuid=self._READ_CHAR_UUID,
                    properties=_Property.READ,
                    permissions=_Permission.READ,
                )
            ],
        ),
        bl4a_api.GattService(
            uuid=self._WRITE_SERVICE_UUID,
            characteristics=[
                bl4a_api.GattCharacteristic(
                    uuid=self._WRITE_CHAR_UUID,
                    properties=_Property.WRITE | _Property.WRITE_NO_RESPONSE,
                    permissions=_Permission.WRITE,
                )
            ],
        ),
        bl4a_api.GattService(
            uuid=self._SUB_SERVICE_UUID,
            characteristics=[
                bl4a_api.GattCharacteristic(
                    uuid=self._SUB_CHAR_UUID,
                    properties=_Property.READ
                    | _Property.NOTIFY
                    | _Property.INDICATE,
                    permissions=_Permission.READ,
                    descriptors=[
                        bl4a_api.GattDescriptor(
                            uuid=_CCCD_UUID,
                            permissions=_Permission.READ | _Permission.WRITE,
                        )
                    ],
                )
            ],
        ),
        bl4a_api.GattService(
            uuid=self._ENC_SERVICE_UUID,
            characteristics=[
                bl4a_api.GattCharacteristic(
                    uuid=self._ENC_CHAR_UUID,
                    properties=_Property.READ,
                    permissions=_Permission.READ_ENCRYPTED,
                )
            ],
        ),
        bl4a_api.GattService(
            uuid=self._MTU_SERVICE_UUID,
            characteristics=[
                bl4a_api.GattCharacteristic(
                    uuid=self._MTU_CHAR_UUID,
                    properties=_Property.WRITE | _Property.READ,
                    permissions=_Permission.WRITE | _Permission.READ,
                )
            ],
        ),
        bl4a_api.GattService(
            uuid=self._RELIABLE_SERVICE_UUID,
            characteristics=[
                bl4a_api.GattCharacteristic(
                    uuid=self._RELIABLE_CHAR_UUID,
                    properties=_Property.WRITE | _Property.READ,
                    permissions=_Permission.WRITE | _Permission.READ,
                )
            ],
        ),
        bl4a_api.GattService(
            uuid=self._DESC_SERVICE_UUID,
            characteristics=[
                bl4a_api.GattCharacteristic(
                    uuid=self._DESC_CHAR_UUID,
                    properties=_Property.READ,
                    permissions=_Permission.READ,
                    descriptors=[
                        bl4a_api.GattDescriptor(
                            uuid=self._DESC_UUID,
                            permissions=_Permission.READ | _Permission.WRITE,
                        )
                    ],
                )
            ],
        ),
        bl4a_api.GattService(
            uuid=self._PERM_SERVICE_UUID,
            characteristics=[
                bl4a_api.GattCharacteristic(
                    uuid=self._PERM_WRITE_ONLY_CHAR_UUID,
                    properties=_Property.WRITE | _Property.READ,
                    permissions=_Permission.WRITE,
                ),
                bl4a_api.GattCharacteristic(
                    uuid=self._PERM_READ_ONLY_CHAR_UUID,
                    properties=_Property.READ | _Property.WRITE,
                    permissions=_Permission.READ,
                ),
                bl4a_api.GattCharacteristic(
                    uuid=self._PERM_CONTAINER_CHAR_UUID,
                    properties=_Property.READ | _Property.WRITE,
                    permissions=_Permission.READ | _Permission.WRITE,
                    descriptors=[
                        bl4a_api.GattDescriptor(
                            uuid=self._PERM_WRITE_ONLY_DESC_UUID,
                            permissions=_Permission.WRITE,
                        ),
                        bl4a_api.GattDescriptor(
                            uuid=self._PERM_READ_ONLY_DESC_UUID,
                            permissions=_Permission.READ,
                        ),
                    ],
                ),
            ],
        ),
        bl4a_api.GattService(
            uuid=self._SC_SERVICE_UUID,
            characteristics=[
                bl4a_api.GattCharacteristic(
                    uuid=self._SC_CHAR_UUID,
                    properties=_Property.READ,
                    permissions=_Permission.READ,
                )
            ],
        ),
    ]

    for service in services:
      await self.dut_gatt_server.add_service(service)

  @navi_test_base.named_parameterized(
      secure=_Variant.SECURE,
      insecure=_Variant.INSECURE,
  )
  async def test_gatt_server_verifier(
      self, variant: _Variant
  ) -> None:
    """Runs GATT server verifier tests.

    Test steps:
      1. Setup GATT services on DUT.
      2. Establish LE connection from REF to DUT (secure or insecure).
      3. Verify Service Discovery (REF discovers DUT services).
      4. Verify Characteristic Read/Write (including encryption check).
      5. Verify Descriptor Read/Write.
      6. Verify Reliable Write.
      7. Verify Connection Parameter Update.
      8. Verify Service Changed (DUT removes service, REF receives indication).

    Args:
      variant: Secure or Insecure connection variant.
    """
    if variant == _Variant.INSECURE:
      # TODO: b/537253189 - Skip insecure tests for now.
      self.skipTest("b/537253189 - Skip insecure tests for now.")

    await self._setup_gatt_services()

    if variant == _Variant.INSECURE:
      self.logger.info("[REF] Connect to DUT.")
      ref_dut_acl = await self._make_le_connection()
    else:
      with self.subTest("Pairing"):
        self.logger.info("=== SubTest: Pairing ===")
        await self.le_connect_and_pair(
            hci.OwnAddressType.RANDOM, direction=constants.Direction.INCOMING
        )
      ref_dut_acl = self.ref.device.find_connection_by_bd_addr(
          hci.Address(self.dut.address),
          transport=bumble.core.PhysicalTransport.LE,
      )
      if not ref_dut_acl:
        self.fail("Failed to find ACL connection between DUT and REF.")
      self.test_case_context.push_async_callback(ref_dut_acl.disconnect)

      with self.subTest("Secure EATT"):
        self.logger.info("=== SubTest: Secure EATT ===")
        await self._verify_secure_eatt(ref_dut_acl)

    # TODO: b/551910700 - Split this test method into dedicated methods.
    async with bumble.device.Peer(ref_dut_acl) as peer:
      with self.subTest("Service Discovery"):
        self.logger.info("=== SubTest: Service Discovery ===")
        await self._verify_service_discovery(peer)

      with self.subTest("Handle Read Request"):
        self.logger.info("=== SubTest: Handle Read Request ===")
        await self._verify_read_request(peer)

      with self.subTest("Handle Write Request (With Response)"):
        self.logger.info(
            "=== SubTest: Handle Write Request (With Response) ==="
        )
        await self._verify_write_request_with_response(peer)

      with self.subTest("Handle Write Request (Without Response)"):
        self.logger.info(
            "=== SubTest: Handle Write Request (Without Response) ==="
        )
        await self._verify_write_request_without_response(peer)

      with self.subTest("Descriptor Read/Write"):
        self.logger.info("=== SubTest: Descriptor Read/Write ===")
        await self._verify_descriptor_read_write(peer)

      with self.subTest("Permission Rejection"):
        self.logger.info("=== SubTest: Permission Rejection ===")
        await self._verify_permission_rejection(peer)

      if variant == _Variant.INSECURE:
        with self.subTest("Encrypted Characteristic Rejection"):
          self.logger.info(
              "=== SubTest: Encrypted Characteristic Rejection ==="
          )
          await self._verify_encrypted_char_rejection(peer)
      else:
        with self.subTest("Encrypted Characteristic Read (Paired)"):
          self.logger.info(
              "=== SubTest: Encrypted Characteristic Read (Paired) ==="
          )
          await self._verify_encrypted_char_read_paired(peer)

      with self.subTest("Subscription (Notification)"):
        self.logger.info("=== SubTest: Subscription (Notification) ===")
        await self._verify_subscription_notification(peer)

      with self.subTest("Subscription (Indication)"):
        self.logger.info("=== SubTest: Subscription (Indication) ===")
        await self._verify_subscription_indication(peer)

      with self.subTest("MTU Behavior (Long Write MTU 23)"):
        self.logger.info("=== SubTest: MTU Behavior (Long Write MTU 23) ===")
        await self._verify_mtu_behavior_long_write(peer)

      with self.subTest("MTU Exchange & Write MTU 512"):
        self.logger.info("=== SubTest: MTU Exchange & Write MTU 512 ===")
        await self._verify_mtu_exchange_and_write(peer)

      with self.subTest("Reliable Write"):
        self.logger.info("=== SubTest: Reliable Write ===")
        await self._verify_reliable_write(peer)

      # ==========================================
      # Destructive Verification Steps
      # ==========================================

      with self.subTest("Service Changed Indication"):
        self.logger.info("=== SubTest: Service Changed Indication ===")
        await self._verify_service_changed_indication(peer)

  # --- Helper Verification Methods ---

  async def _verify_service_discovery(self, peer: bumble.device.Peer) -> None:
    self.logger.info("[REF] Check discovered services.")
    discovered_services = peer.get_services_by_uuid(
        bumble.core.UUID(self._ADD_SERVICE_UUID)
    )
    self.assertLen(discovered_services, 1)
    (service,) = discovered_services
    characteristics = service.get_characteristics_by_uuid(
        bumble.core.UUID(self._ADD_CHAR_UUID)
    )
    self.assertLen(characteristics, 1)
    (characteristic,) = characteristics
    self.assertEqual(
        characteristic.properties, gatt.Characteristic.Properties.READ
    )

  async def _verify_read_request(self, peer: bumble.device.Peer) -> None:
    characteristics = peer.get_characteristics_by_uuid(
        bumble.core.UUID(self._READ_CHAR_UUID)
    )
    self.assertLen(characteristics, 1)
    (characteristic,) = characteristics

    self.logger.info("[REF] Initiate characteristic read.")
    read_task = asyncio.create_task(characteristic.read_value())

    read_request = await self.dut_gatt_server.wait_for_event(
        event=bl4a_api.GattCharacteristicReadRequest,
        predicate=lambda request: (
            request.characteristic_uuid == self._READ_CHAR_UUID
        ),
    )
    expected_data = b"test_read_data"
    self.logger.info("[DUT] Send read response.")
    self.dut_gatt_server.send_response(
        address=read_request.address,
        request_id=read_request.request_id,
        status=android_constants.GattStatus.SUCCESS,
        value=expected_data,
    )
    self.assertEqual(await read_task, expected_data)

  async def _verify_write_request_with_response(
      self, peer: bumble.device.Peer
  ) -> None:
    characteristics = peer.get_characteristics_by_uuid(
        bumble.core.UUID(self._WRITE_CHAR_UUID)
    )
    self.assertLen(characteristics, 1)
    (characteristic,) = characteristics

    self.logger.info("[REF] Initiate characteristic write (with response).")
    expected_data = b"test_write_data_resp"
    write_task = asyncio.create_task(
        characteristic.write_value(expected_data, with_response=True)
    )

    write_request = await self.dut_gatt_server.wait_for_event(
        event=bl4a_api.GattCharacteristicWriteRequest,
        predicate=lambda request: (
            request.characteristic_uuid == self._WRITE_CHAR_UUID
        ),
    )
    self.assertEqual(write_request.value, expected_data)
    self.assertTrue(write_request.response_needed)

    self.logger.info("[DUT] Send write response.")
    self.dut_gatt_server.send_response(
        address=write_request.address,
        request_id=write_request.request_id,
        status=android_constants.GattStatus.SUCCESS,
        value=b"",
    )
    await write_task

  async def _verify_write_request_without_response(
      self, peer: bumble.device.Peer
  ) -> None:
    characteristics = peer.get_characteristics_by_uuid(
        bumble.core.UUID(self._WRITE_CHAR_UUID)
    )
    self.assertLen(characteristics, 1)
    (characteristic,) = characteristics

    self.logger.info("[REF] Initiate characteristic write (without response).")
    expected_data = b"write_no_resp"
    await characteristic.write_value(expected_data, with_response=False)

    write_request = await self.dut_gatt_server.wait_for_event(
        event=bl4a_api.GattCharacteristicWriteRequest,
        predicate=lambda request: (
            request.characteristic_uuid == self._WRITE_CHAR_UUID
        ),
    )
    self.assertEqual(write_request.value, expected_data)
    self.assertFalse(write_request.response_needed)

  async def _verify_descriptor_read_write(
      self, peer: bumble.device.Peer
  ) -> None:
    dut_desc_char = bl4a_api.find_characteristic_by_uuid(
        self._DESC_CHAR_UUID, self.dut_gatt_server.services
    )
    self.assertTrue(dut_desc_char.handle)
    assert dut_desc_char.handle is not None
    dut_desc_char_handle = dut_desc_char.handle

    ref_characteristics = peer.get_characteristics_by_uuid(
        bumble.core.UUID(self._DESC_CHAR_UUID)
    )
    self.assertLen(ref_characteristics, 1)
    (ref_characteristic,) = ref_characteristics

    descriptors = await ref_characteristic.discover_descriptors()
    target_descriptors = [
        d for d in descriptors if d.type == bumble.core.UUID(self._DESC_UUID)
    ]
    self.assertLen(target_descriptors, 1)
    (ref_descriptor,) = target_descriptors

    # Read Descriptor
    read_task = asyncio.create_task(ref_descriptor.read_value())
    read_request = await self.dut_gatt_server.wait_for_event(
        event=bl4a_api.GattDescriptorReadRequest,
        predicate=lambda r: (
            r.characteristic_handle == dut_desc_char_handle
            and r.descriptor_uuid == self._DESC_UUID
        ),
    )
    expected_value = b"desc_val"
    self.dut_gatt_server.send_response(
        address=read_request.address,
        request_id=read_request.request_id,
        status=android_constants.GattStatus.SUCCESS,
        value=expected_value,
    )
    self.assertEqual(await read_task, expected_value)

    # Write Descriptor
    write_value = b"new_desc_val"
    write_task = asyncio.create_task(ref_descriptor.write_value(write_value))
    write_request = await self.dut_gatt_server.wait_for_event(
        event=bl4a_api.GattDescriptorWriteRequest,
        predicate=lambda r: (
            r.characteristic_handle == dut_desc_char_handle
            and r.descriptor_uuid == self._DESC_UUID
        ),
    )
    self.assertEqual(write_request.value, write_value)
    self.dut_gatt_server.send_response(
        address=write_request.address,
        request_id=write_request.request_id,
        status=android_constants.GattStatus.SUCCESS,
        value=b"",
    )
    await write_task

  async def _verify_permission_rejection(
      self, peer: bumble.device.Peer
  ) -> None:
    # Read on Write-Only Characteristic
    ref_write_only_chars = peer.get_characteristics_by_uuid(
        bumble.core.UUID(self._PERM_WRITE_ONLY_CHAR_UUID)
    )
    self.assertLen(ref_write_only_chars, 1)
    (write_only_char,) = ref_write_only_chars
    with self.assertRaises(bumble.core.ProtocolError) as context:
      await write_only_char.read_value()
    self.assertEqual(
        context.exception.error_code,
        att.ATT_READ_NOT_PERMITTED_ERROR,
    )

    # Write on Read-Only Characteristic
    ref_read_only_chars = peer.get_characteristics_by_uuid(
        bumble.core.UUID(self._PERM_READ_ONLY_CHAR_UUID)
    )
    self.assertLen(ref_read_only_chars, 1)
    (read_only_char,) = ref_read_only_chars
    with self.assertRaises(bumble.core.ProtocolError) as context:
      await read_only_char.write_value(b"test", with_response=True)
    self.assertEqual(
        context.exception.error_code,
        att.ATT_WRITE_NOT_PERMITTED_ERROR,
    )

    # Get container characteristic to access descriptors
    ref_container_chars = peer.get_characteristics_by_uuid(
        bumble.core.UUID(self._PERM_CONTAINER_CHAR_UUID)
    )
    self.assertLen(ref_container_chars, 1)
    (container_char,) = ref_container_chars
    descriptors = await container_char.discover_descriptors()

    # Read on Write-Only Descriptor
    write_only_descs = [
        d
        for d in descriptors
        if d.type == bumble.core.UUID(self._PERM_WRITE_ONLY_DESC_UUID)
    ]
    self.assertLen(write_only_descs, 1)
    (write_only_desc,) = write_only_descs
    with self.assertRaises(bumble.core.ProtocolError) as context:
      await write_only_desc.read_value()
    self.assertEqual(
        context.exception.error_code,
        att.ATT_READ_NOT_PERMITTED_ERROR,
    )

    # Write on Read-Only Descriptor
    read_only_descs = [
        d
        for d in descriptors
        if d.type == bumble.core.UUID(self._PERM_READ_ONLY_DESC_UUID)
    ]
    self.assertLen(read_only_descs, 1)
    (read_only_desc,) = read_only_descs
    with self.assertRaises(bumble.core.ProtocolError) as context:
      await read_only_desc.write_value(b"test", with_response=True)
    self.assertEqual(
        context.exception.error_code,
        att.ATT_WRITE_NOT_PERMITTED_ERROR,
    )

  async def _verify_encrypted_char_rejection(
      self, peer: bumble.device.Peer
  ) -> None:
    ref_characteristics = peer.get_characteristics_by_uuid(
        bumble.core.UUID(self._ENC_CHAR_UUID)
    )
    self.assertLen(ref_characteristics, 1)
    (characteristic,) = ref_characteristics

    self.logger.info(
        "[REF] Attempt to read encrypted characteristic unauthenticated."
    )
    with self.assertRaises(bumble.core.ProtocolError) as context:
      await characteristic.read_value()
    self.assertEqual(
        context.exception.error_code,
        att.ATT_INSUFFICIENT_AUTHENTICATION_ERROR,
    )

  async def _verify_subscription_notification(
      self, peer: bumble.device.Peer
  ) -> None:
    dut_sub_char = bl4a_api.find_characteristic_by_uuid(
        self._SUB_CHAR_UUID, self.dut_gatt_server.services
    )
    self.assertTrue(dut_sub_char.handle)
    assert dut_sub_char.handle is not None
    dut_sub_char_handle = dut_sub_char.handle

    ref_characteristics = peer.get_characteristics_by_uuid(
        bumble.core.UUID(self._SUB_CHAR_UUID)
    )
    self.assertLen(ref_characteristics, 1)
    (ref_characteristic,) = ref_characteristics

    self.logger.info("[REF] Subscribe characteristic (Notification).")
    notification_queue = asyncio.Queue[bytes]()
    expected_data = b"test_notify_data"
    subscribe_task = asyncio.create_task(
        ref_characteristic.subscribe(
            notification_queue.put_nowait, prefer_notify=True
        )
    )

    self.logger.info("[DUT] Wait for CCCD write request.")
    subscribe_request = await self.dut_gatt_server.wait_for_event(
        event=bl4a_api.GattDescriptorWriteRequest,
        predicate=lambda request: (
            request.characteristic_handle == dut_sub_char_handle
            and request.descriptor_uuid == _CCCD_UUID
        ),
    )
    self.dut_gatt_server.send_response(
        address=subscribe_request.address,
        request_id=subscribe_request.request_id,
        status=android_constants.GattStatus.SUCCESS,
        value=b"",
    )
    await subscribe_task

    self.logger.info("[DUT] Send notification.")
    self.dut_gatt_server.send_notification(
        address=self.ref.random_address,
        characteristic_handle=dut_sub_char_handle,
        confirm=False,
        value=expected_data,
    )

    self.logger.info("[REF] Verify notification received.")
    async with self.assert_not_timeout(_DEFAULT_STEP_TIMEOUT_SECONDS):
      self.assertEqual(await notification_queue.get(), expected_data)

  async def _verify_subscription_indication(
      self, peer: bumble.device.Peer
  ) -> None:
    dut_sub_char = bl4a_api.find_characteristic_by_uuid(
        self._SUB_CHAR_UUID, self.dut_gatt_server.services
    )
    self.assertTrue(dut_sub_char.handle)
    assert dut_sub_char.handle is not None
    dut_sub_char_handle = dut_sub_char.handle

    ref_characteristics = peer.get_characteristics_by_uuid(
        bumble.core.UUID(self._SUB_CHAR_UUID)
    )
    self.assertLen(ref_characteristics, 1)
    (ref_characteristic,) = ref_characteristics

    self.logger.info("[REF] Subscribe characteristic (Indication).")
    indication_queue = asyncio.Queue[bytes]()
    expected_data = b"test_indicate_data"
    subscribe_task = asyncio.create_task(
        ref_characteristic.subscribe(
            indication_queue.put_nowait, prefer_notify=False
        )
    )

    self.logger.info("[DUT] Wait for CCCD write request (Indication).")
    subscribe_request = await self.dut_gatt_server.wait_for_event(
        event=bl4a_api.GattDescriptorWriteRequest,
        predicate=lambda request: (
            request.characteristic_handle == dut_sub_char_handle
            and request.descriptor_uuid == _CCCD_UUID
        ),
    )
    self.dut_gatt_server.send_response(
        address=subscribe_request.address,
        request_id=subscribe_request.request_id,
        status=android_constants.GattStatus.SUCCESS,
        value=b"",
    )
    await subscribe_task

    self.logger.info("[DUT] Send indication.")
    self.dut_gatt_server.send_notification(
        address=self.ref.random_address,
        characteristic_handle=dut_sub_char_handle,
        confirm=True,
        value=expected_data,
    )

    self.logger.info("[REF] Verify indication received.")
    async with self.assert_not_timeout(_DEFAULT_STEP_TIMEOUT_SECONDS):
      self.assertEqual(await indication_queue.get(), expected_data)

  async def _verify_mtu_behavior_long_write(
      self, peer: bumble.device.Peer
  ) -> None:
    characteristics = peer.get_characteristics_by_uuid(
        bumble.core.UUID(self._MTU_CHAR_UUID)
    )
    self.assertLen(characteristics, 1)
    (characteristic,) = characteristics
    handle = characteristic.handle
    client = peer.gatt_client

    # Test Long Write on default MTU (23)
    large_value = bytes([i % 256 for i in range(512)])

    # We must manually send prepare writes because Bumble doesn't support
    # long write.
    # MTU is default (23). Max payload for prepare write is MTU - 5 = 18.
    chunk_size = 18

    received_value = bytearray()
    for offset in range(0, len(large_value), chunk_size):
      chunk = large_value[offset : offset + chunk_size]
      prepare_task = asyncio.create_task(
          client.send_request(
              att.ATT_Prepare_Write_Request(
                  attribute_handle=handle,
                  value_offset=offset,
                  part_attribute_value=chunk,
              )
          )
      )
      write_request = await self.dut_gatt_server.wait_for_event(
          event=bl4a_api.GattCharacteristicWriteRequest,
          predicate=lambda r, off=offset: (
              r.characteristic_uuid == self._MTU_CHAR_UUID and r.offset == off
          ),
      )
      self.assertTrue(write_request.prepared_write)
      self.assertEqual(write_request.value, chunk)
      received_value.extend(write_request.value)
      self.dut_gatt_server.send_response(
          address=write_request.address,
          request_id=write_request.request_id,
          status=android_constants.GattStatus.SUCCESS,
          value=write_request.value,
          offset=write_request.offset,
      )
      async with self.assert_not_timeout(_DEFAULT_STEP_TIMEOUT_SECONDS):
        response = await prepare_task
      if response.op_code == att.Opcode.ATT_ERROR_RESPONSE:
        raise att.ATT_Error(error_code=response.error_code, message=response)

    execute_task = asyncio.create_task(
        client.send_request(att.ATT_Execute_Write_Request(flags=1))  # Commit
    )
    execute_request = await self.dut_gatt_server.wait_for_event(
        event=bl4a_api.GattExecuteWrite,
        predicate=lambda e: (
            e.address
            == peer.connection.self_address.to_string(with_type_qualifier=False)
        ),
    )
    self.assertTrue(execute_request.execute)
    self.dut_gatt_server.send_response(
        address=execute_request.address,
        request_id=execute_request.request_id,
        status=android_constants.GattStatus.SUCCESS,
        value=b"",
    )
    async with self.assert_not_timeout(_DEFAULT_STEP_TIMEOUT_SECONDS):
      response = await execute_task
    if response.op_code == att.Opcode.ATT_ERROR_RESPONSE:
      raise att.ATT_Error(error_code=response.error_code, message=response)

    self.assertEqual(bytes(received_value), large_value)

  async def _verify_mtu_exchange_and_write(
      self, peer: bumble.device.Peer
  ) -> None:
    characteristics = peer.get_characteristics_by_uuid(
        bumble.core.UUID(self._MTU_CHAR_UUID)
    )
    self.assertLen(characteristics, 1)
    (characteristic,) = characteristics
    large_value = bytes([i % 256 for i in range(512)])

    # Request MTU change to 512
    mtu_changed_task = asyncio.create_task(
        self.dut_gatt_server.wait_for_event(
            event=bl4a_api.GattServerMtuChanged,
            predicate=lambda e: e.address
            == peer.connection.self_address.to_string(
                with_type_qualifier=False
            ),
        )
    )

    negotiated_mtu = await peer.request_mtu(517)
    self.assertEqual(negotiated_mtu, 517)

    server_mtu_event = await mtu_changed_task
    self.assertEqual(server_mtu_event.mtu, negotiated_mtu)

    # Test Write on larger MTU
    write_task = asyncio.create_task(
        characteristic.write_value(large_value, with_response=True)
    )

    write_request = await self.dut_gatt_server.wait_for_event(
        event=bl4a_api.GattCharacteristicWriteRequest,
        predicate=lambda r: r.characteristic_uuid == self._MTU_CHAR_UUID,
    )
    self.assertFalse(write_request.prepared_write)
    self.assertEqual(write_request.value, large_value)

    self.dut_gatt_server.send_response(
        address=write_request.address,
        request_id=write_request.request_id,
        status=android_constants.GattStatus.SUCCESS,
        value=b"",
    )
    await write_task

  async def _verify_reliable_write(self, peer: bumble.device.Peer) -> None:
    characteristics = peer.get_characteristics_by_uuid(
        bumble.core.UUID(self._RELIABLE_CHAR_UUID)
    )
    self.assertLen(characteristics, 1)
    (characteristic,) = characteristics
    handle = characteristic.handle
    client = peer.gatt_client

    # 1. Abort Test
    abort_value = b"abort_value"
    prepare_task = asyncio.create_task(
        client.send_request(
            att.ATT_Prepare_Write_Request(
                attribute_handle=handle,
                value_offset=0,
                part_attribute_value=abort_value,
            )
        )
    )

    write_request = await self.dut_gatt_server.wait_for_event(
        event=bl4a_api.GattCharacteristicWriteRequest,
        predicate=lambda r: r.characteristic_uuid == self._RELIABLE_CHAR_UUID,
    )
    self.assertTrue(write_request.prepared_write)
    self.assertEqual(write_request.value, abort_value)

    self.dut_gatt_server.send_response(
        address=write_request.address,
        request_id=write_request.request_id,
        status=android_constants.GattStatus.SUCCESS,
        value=write_request.value,
        offset=write_request.offset,
    )
    async with self.assert_not_timeout(_DEFAULT_STEP_TIMEOUT_SECONDS):
      await prepare_task

    execute_task = asyncio.create_task(
        client.send_request(att.ATT_Execute_Write_Request(flags=0))  # Abort
    )

    execute_request = await self.dut_gatt_server.wait_for_event(
        event=bl4a_api.GattExecuteWrite,
        predicate=lambda e: e.address
        == peer.connection.self_address.to_string(with_type_qualifier=False),
    )
    self.assertFalse(execute_request.execute)

    self.dut_gatt_server.send_response(
        address=execute_request.address,
        request_id=execute_request.request_id,
        status=android_constants.GattStatus.SUCCESS,
        value=b"",
    )
    async with self.assert_not_timeout(_DEFAULT_STEP_TIMEOUT_SECONDS):
      await execute_task

    # 2. Commit Test
    val1 = b"val1_" * 100
    prepare_task1 = asyncio.create_task(
        client.send_request(
            att.ATT_Prepare_Write_Request(
                attribute_handle=handle,
                value_offset=0,
                part_attribute_value=val1,
            )
        )
    )
    write_request1 = await self.dut_gatt_server.wait_for_event(
        event=bl4a_api.GattCharacteristicWriteRequest,
        predicate=lambda r: r.characteristic_uuid == self._RELIABLE_CHAR_UUID,
    )
    self.assertTrue(write_request1.prepared_write)
    self.assertEqual(write_request1.value, val1)
    self.dut_gatt_server.send_response(
        address=write_request1.address,
        request_id=write_request1.request_id,
        status=android_constants.GattStatus.SUCCESS,
        value=write_request1.value,
        offset=write_request1.offset,
    )
    async with self.assert_not_timeout(_DEFAULT_STEP_TIMEOUT_SECONDS):
      await prepare_task1

    val2 = b"val2_" * 100
    prepare_task2 = asyncio.create_task(
        client.send_request(
            att.ATT_Prepare_Write_Request(
                attribute_handle=handle,
                value_offset=len(val1),
                part_attribute_value=val2,
            )
        )
    )
    write_request2 = await self.dut_gatt_server.wait_for_event(
        event=bl4a_api.GattCharacteristicWriteRequest,
        predicate=lambda r: (
            r.characteristic_uuid == self._RELIABLE_CHAR_UUID
            and r.offset == len(val1)
        ),
    )
    self.assertTrue(write_request2.prepared_write)
    self.assertEqual(write_request2.value, val2)
    self.dut_gatt_server.send_response(
        address=write_request2.address,
        request_id=write_request2.request_id,
        status=android_constants.GattStatus.SUCCESS,
        value=write_request2.value,
        offset=write_request2.offset,
    )
    async with self.assert_not_timeout(_DEFAULT_STEP_TIMEOUT_SECONDS):
      await prepare_task2

    execute_task2 = asyncio.create_task(
        client.send_request(att.ATT_Execute_Write_Request(flags=1))  # Commit
    )
    execute_request2 = await self.dut_gatt_server.wait_for_event(
        event=bl4a_api.GattExecuteWrite,
        predicate=lambda e: e.address
        == peer.connection.self_address.to_string(with_type_qualifier=False),
    )
    self.assertTrue(execute_request2.execute)
    self.dut_gatt_server.send_response(
        address=execute_request2.address,
        request_id=execute_request2.request_id,
        status=android_constants.GattStatus.SUCCESS,
        value=b"",
    )
    async with self.assert_not_timeout(_DEFAULT_STEP_TIMEOUT_SECONDS):
      await execute_task2

  async def _verify_secure_eatt(
      self, ref_dut_acl: bumble.device.Connection
  ) -> None:
    self.logger.info("[REF] Connect EATT over secure LE bond.")
    eatt_client = await gatt_client.Client.connect_eatt(ref_dut_acl)
    self.assertIsInstance(eatt_client, gatt_client.Client)

    self.logger.info("[REF] Discover secure services.")
    services = await eatt_client.discover_services()
    self.assertNotEmpty(services)

  async def _verify_encrypted_char_read_paired(
      self, peer: bumble.device.Peer
  ) -> None:
    ref_characteristics = peer.get_characteristics_by_uuid(
        bumble.core.UUID(self._ENC_CHAR_UUID)
    )
    self.assertLen(ref_characteristics, 1)
    (characteristic,) = ref_characteristics

    self.logger.info(
        "[REF] Attempt to read encrypted characteristic after pairing."
    )
    read_task = asyncio.create_task(characteristic.read_value())
    read_request = await self.dut_gatt_server.wait_for_event(
        event=bl4a_api.GattCharacteristicReadRequest,
        predicate=lambda r: r.characteristic_uuid == self._ENC_CHAR_UUID,
    )
    expected_data = b"secure_data"
    self.dut_gatt_server.send_response(
        address=read_request.address,
        request_id=read_request.request_id,
        status=android_constants.GattStatus.SUCCESS,
        value=expected_data,
    )
    self.assertEqual(await read_task, expected_data)

  async def _verify_service_changed_indication(
      self, peer: bumble.device.Peer
  ) -> None:
    gatt_profile_client = await peer.discover_service_and_create_proxy(
        gatt_service.GenericAttributeProfileServiceProxy
    )
    self.assertIsNotNone(gatt_profile_client)
    self.assertIsNotNone(gatt_profile_client.service_changed_characteristic)
    assert gatt_profile_client.service_changed_characteristic is not None

    service_changed_queue = asyncio.Queue[bytes]()
    await gatt_profile_client.service_changed_characteristic.discover_descriptors()
    cccd = gatt_profile_client.service_changed_characteristic.get_descriptor(
        gatt.GATT_CLIENT_CHARACTERISTIC_CONFIGURATION_DESCRIPTOR
    )
    char_handle = gatt_profile_client.service_changed_characteristic.handle
    if cccd:
      self.logger.info(
          "[REF] CCCD found for Service Changed. Subscribing normally."
      )
      await gatt_profile_client.service_changed_characteristic.subscribe(
          service_changed_queue.put_nowait, prefer_notify=False
      )
    else:
      self.logger.info(
          "[REF] No CCCD found for Service Changed. Manually registering"
          " subscriber."
      )
      peer.gatt_client.indication_subscribers.setdefault(
          char_handle, set()
      ).add(service_changed_queue.put_nowait)

    try:
      self.logger.info("[DUT] Remove service to trigger Service Changed.")
      await self.dut_gatt_server.remove_service(self._SC_SERVICE_UUID)

      self.logger.info("[REF] Wait for Service Changed indication.")
      async with self.assert_not_timeout(_DEFAULT_STEP_TIMEOUT_SECONDS):
        indication_value = await service_changed_queue.get()
        self.logger.info(
            "[REF] Received Service Changed indication: %s",
            indication_value.hex(),
        )
        self.assertLen(indication_value, 4)
    finally:
      if not cccd:
        peer.gatt_client.indication_subscribers.get(char_handle, set()).discard(
            service_changed_queue.put_nowait
        )


if __name__ == "__main__":
  test_runner.main()
