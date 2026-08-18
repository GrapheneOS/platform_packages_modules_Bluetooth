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

"""Integration tests for GATT Client profile."""

import asyncio
import dataclasses
import enum

from bumble import att
from bumble import core
from bumble import device
from bumble import gatt
from bumble import gatt_server
from bumble import hci
from bumble import pairing
from bumble import utils
from mobly import signals
from mobly.snippet import errors as snippet_errors
from typing_extensions import override

from navi.tests import navi_test_base
from navi.utils import android_constants
from navi.utils import bl4a_api
from navi.utils import constants

_DEFAULT_STEP_TIMEOUT_SECONDS = 20.0


@enum.unique
class _Variant(enum.Enum):
  """An enumeration representing connection security mode."""

  SECURE = "secure"
  INSECURE = "insecure"


class RejectingPairingDelegate(pairing.PairingDelegate):

  async def accept(self) -> bool:
    return False


@dataclasses.dataclass
class PreparedWrite:
  handle: int
  offset: int
  value: bytes


class ReliableWriteGattServer(gatt_server.Server):
  """GATT Server supporting Prepare and Execute Write operations."""

  def __init__(self, dev: device.Device) -> None:
    super().__init__(dev)
    self._prepared_writes: dict[att.Bearer, list[PreparedWrite]] = {}
    self.execute_write_event = asyncio.Event()

  async def wait_for_execute_write(
      self, timeout: float = _DEFAULT_STEP_TIMEOUT_SECONDS
  ) -> None:
    await asyncio.wait_for(self.execute_write_event.wait(), timeout=timeout)

  def on_att_prepare_write_request(
      self, bearer: att.Bearer, request: att.ATT_Prepare_Write_Request
  ) -> None:
    writes = self._prepared_writes.setdefault(bearer, [])
    writes.append(
        PreparedWrite(
            request.attribute_handle,
            request.value_offset,
            request.part_attribute_value,
        )
    )

    response = att.ATT_Prepare_Write_Response(
        attribute_handle=request.attribute_handle,
        value_offset=request.value_offset,
        part_attribute_value=request.part_attribute_value,
    )
    self.send_response(bearer, response)

  @utils.AsyncRunner.run_in_task()
  async def on_att_execute_write_request(
      self, bearer: att.Bearer, request: att.ATT_Execute_Write_Request
  ) -> None:
    writes = self._prepared_writes.pop(bearer, [])
    if request.flags == 1:
      by_handle = {}
      for w in writes:
        by_handle.setdefault(w.handle, []).append(w)

      for handle, hwrites in by_handle.items():
        hwrites.sort(key=lambda w: w.offset)
        full_value = bytearray()
        for w in hwrites:
          if len(full_value) < w.offset:
            full_value.extend(b"\x00" * (w.offset - len(full_value)))
          full_value[w.offset : w.offset + len(w.value)] = w.value

        attribute = self.get_attribute(handle)
        if attribute:
          try:
            await attribute.write_value(bearer, bytes(full_value))
          except att.ATT_Error as error:
            response = att.ATT_Error_Response(
                request_opcode_in_error=request.op_code,
                attribute_handle_in_error=error.att_handle,
                error_code=error.error_code,
            )
            self.send_response(bearer, response)
            self.execute_write_event.set()
            return
          except Exception:  # pylint: disable=broad-except
            response = att.ATT_Error_Response(
                request_opcode_in_error=request.op_code,
                attribute_handle_in_error=0x0000,
                error_code=att.ATT_UNLIKELY_ERROR_ERROR,
            )
            self.send_response(bearer, response)
            self.execute_write_event.set()
            return

    response = att.ATT_Execute_Write_Response()
    self.send_response(bearer, response)
    self.execute_write_event.set()


class GattClientTest(navi_test_base.TwoDevicesTestBase):

  # UUIDs
  _DISCOVER_SERVICE_UUID = "11111111-1111-1111-1111-111111111111"
  _INCLUDED_SERVICE_UUID = "00002222-0000-1000-8000-00805f9b34fb"

  _WRITE_SERVICE_UUID = "33333333-3333-3333-3333-333333333333"
  _WRITE_CHAR_UUID = "44444444-4444-4444-4444-444444444444"

  _READ_SERVICE_UUID = "55555555-5555-5555-5555-555555555555"
  _READ_CHAR_UUID = "66666666-6666-6666-6666-666666666666"

  _AUTH_SERVICE_UUID = "77777777-7777-7777-7777-777777777777"
  _AUTH_READ_CHAR_UUID = "88888888-8888-8888-8888-888888888888"

  _SUB_SERVICE_UUID = "99999999-9999-9999-9999-999999999999"
  _SUB_CHAR_UUID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"

  _DESC_SERVICE_UUID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
  _DESC_CHAR_UUID = "cccccccc-cccc-cccc-cccc-cccccccccccc"
  _DESC_UUID = "dddddddd-dddd-dddd-dddd-dddddddddddd"

  _PERM_SERVICE_UUID = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
  _PERM_WRITE_ONLY_CHAR_UUID = "f0000000-0000-0000-0000-000000000001"
  _PERM_READ_ONLY_CHAR_UUID = "f0000000-0000-0000-0000-000000000002"
  _PERM_CONTAINER_CHAR_UUID = "f0000000-0000-0000-0000-000000000005"
  _PERM_WRITE_ONLY_DESC_UUID = "f0000000-0000-0000-0000-000000000003"
  _PERM_READ_ONLY_DESC_UUID = "f0000000-0000-0000-0000-000000000004"

  _MTU_SERVICE_UUID = "f1000000-0000-0000-0000-000000000000"
  _MTU_CHAR_UUID = "f1000000-0000-0000-0000-000000000001"

  _RELIABLE_SERVICE_UUID = "f2000000-0000-0000-0000-000000000000"
  _RELIABLE_CHAR_UUID = "f2000000-0000-0000-0000-000000000001"

  # REF state
  _ref_read_char_value: bytes = b""
  _ref_auth_char_value: bytes = b""
  _ref_sub_char: gatt.Characteristic | None = None
  _ref_desc_value: bytes = b""
  _ref_desc: gatt.Descriptor | None = None
  _ref_mtu_char_value: bytes = b""
  _ref_gatt_server: ReliableWriteGattServer

  @override
  async def async_setup_class(self) -> None:
    await super().async_setup_class()
    if self.dut.getprop(android_constants.Property.GATT_ENABLED) != "true":
      raise signals.TestAbortClass("GATT is not enabled on DUT.")

  async def _establish_gatt_connection(
      self, *, secure: bool = False
  ) -> bl4a_api.GattClient:
    """Establishes a GATT connection with parameterized security."""
    self.logger.info("[REF] Start advertising.")
    await self.ref.device.start_advertising(
        own_address_type=hci.OwnAddressType.RANDOM
    )

    if secure:
      self.logger.info("[DUT] Establish secure LE bonding first.")
      await self.le_connect_and_pair(
          ref_address_type=hci.OwnAddressType.RANDOM,
          direction=constants.Direction.OUTGOING,
      )
      self.logger.info("[REF] Re-start advertising after bonding.")
      await self.ref.device.start_advertising(
          own_address_type=hci.OwnAddressType.RANDOM
      )

    self.logger.info("[DUT] Connect GATT client to REF.")
    gatt_client = await self.dut.bl4a.connect_gatt_client(
        self.ref.random_address,
        android_constants.Transport.LE,
        android_constants.AddressTypeStatus.RANDOM,
    )
    self.test_case_context.push(gatt_client)
    return gatt_client

  def _find_ref_characteristic(self, uuid: str) -> gatt.Characteristic | None:
    for service in self.ref.device.gatt_server.services:
      for char in service.characteristics:
        if char.uuid == uuid:
          return char
    return None

  def _find_characteristic(
      self,
      services: list[bl4a_api.GattService],
      uuid: str,
  ) -> bl4a_api.GattCharacteristic:
    char = bl4a_api.find_characteristic_by_uuid(uuid, services)
    self.assertIsNotNone(char, f"Characteristic {uuid} not found")
    self.assertTrue(char.handle, f"Characteristic {uuid} has no handle")
    return char

  def _reject_read(self, connection: device.Connection) -> None:
    del connection
    self.logger.info("[REF] reject_read called!")
    raise att.ATT_Error(
        error_code=att.ErrorCode.READ_NOT_PERMITTED,
        att_handle=0x0000,
    )

  def _reject_write(self, connection: device.Connection, value: bytes) -> None:
    del connection, value
    self.logger.info("[REF] reject_write called!")
    raise att.ATT_Error(
        error_code=att.ErrorCode.WRITE_NOT_PERMITTED,
        att_handle=0x0000,
    )

  def _setup_ref_gatt_services(self) -> None:
    """Configures and adds all required services to the REF GATT server."""
    self.logger.info("[REF] Add all services to GATT server.")
    self._ref_gatt_server = ReliableWriteGattServer(self.ref.device)
    self.ref.device.gatt_server = self._ref_gatt_server
    self.ref.device.add_default_services()

    # TODO: b/551910700 - Declare services at the top of the class, and add them
    # in test setup phase to make each test case independent.
    # 1. Discover Service
    included_service = gatt.Service(
        uuid=core.UUID(0x2222),
        primary=False,
        characteristics=[],
    )
    self.ref.device.add_service(included_service)
    self.ref.device.add_service(
        gatt.Service(
            uuid=self._DISCOVER_SERVICE_UUID,
            characteristics=[],
            included_services=[included_service],
        )
    )

    # 2. Write Service
    self.ref.device.add_service(
        gatt.Service(
            uuid=self._WRITE_SERVICE_UUID,
            characteristics=[
                gatt.Characteristic(
                    uuid=self._WRITE_CHAR_UUID,
                    properties=(
                        gatt.Characteristic.Properties.WRITE
                        | gatt.Characteristic.Properties.WRITE_WITHOUT_RESPONSE
                    ),
                    permissions=gatt.Characteristic.Permissions.WRITEABLE,
                    value=b"",
                )
            ],
        )
    )

    # 3. Read Service
    self._ref_read_char_value = b"test_read_value"
    self.ref.device.add_service(
        gatt.Service(
            uuid=self._READ_SERVICE_UUID,
            characteristics=[
                gatt.Characteristic(
                    uuid=self._READ_CHAR_UUID,
                    properties=gatt.Characteristic.Properties.READ,
                    permissions=gatt.Characteristic.Permissions.READABLE,
                    value=self._ref_read_char_value,
                )
            ],
        )
    )

    # 4. Auth Read Service
    self._ref_auth_char_value = b"sensitive_data"
    self.ref.device.add_service(
        gatt.Service(
            uuid=self._AUTH_SERVICE_UUID,
            characteristics=[
                gatt.Characteristic(
                    uuid=self._AUTH_READ_CHAR_UUID,
                    properties=gatt.Characteristic.Properties.READ,
                    permissions=gatt.Characteristic.Permissions.READ_REQUIRES_AUTHENTICATION,
                    value=self._ref_auth_char_value,
                )
            ],
        )
    )

    # 5. Subscribe Service
    self._ref_sub_char = gatt.Characteristic(
        uuid=self._SUB_CHAR_UUID,
        properties=(
            gatt.Characteristic.Properties.READ
            | gatt.Characteristic.Properties.NOTIFY
            | gatt.Characteristic.Properties.INDICATE
        ),
        permissions=gatt.Characteristic.Permissions.READABLE,
        value=b"initial_sub_value",
    )
    self.ref.device.add_service(
        gatt.Service(
            uuid=self._SUB_SERVICE_UUID,
            characteristics=[self._ref_sub_char],
        )
    )

    # 6. Descriptor Service
    self._ref_desc_value = b"desc_val"

    def on_write_desc(connection: device.Connection, value: bytes) -> None:
      del connection
      self._ref_desc_value = value

    self._ref_desc = gatt.Descriptor(
        self._DESC_UUID,
        gatt.Attribute.Permissions.READABLE
        | gatt.Attribute.Permissions.WRITEABLE,
        gatt.CharacteristicValue(
            read=lambda connection: self._ref_desc_value, write=on_write_desc
        ),
    )
    self.ref.device.add_service(
        gatt.Service(
            uuid=self._DESC_SERVICE_UUID,
            characteristics=[
                gatt.Characteristic(
                    uuid=self._DESC_CHAR_UUID,
                    properties=gatt.Characteristic.Properties.READ,
                    permissions=gatt.Characteristic.Permissions.READABLE,
                    descriptors=[self._ref_desc],
                )
            ],
        )
    )

    # 7. Permission Rejection Service
    self.ref.device.add_service(
        gatt.Service(
            uuid=self._PERM_SERVICE_UUID,
            characteristics=[
                gatt.Characteristic(
                    uuid=self._PERM_WRITE_ONLY_CHAR_UUID,
                    properties=(
                        gatt.Characteristic.Properties.READ
                        | gatt.Characteristic.Properties.WRITE
                    ),
                    permissions=gatt.Characteristic.Permissions.WRITEABLE,
                    value=gatt.CharacteristicValue(
                        read=self._reject_read,
                        write=lambda _, __: None,
                    ),
                ),
                gatt.Characteristic(
                    uuid=self._PERM_READ_ONLY_CHAR_UUID,
                    properties=(
                        gatt.Characteristic.Properties.READ
                        | gatt.Characteristic.Properties.WRITE
                    ),
                    permissions=gatt.Characteristic.Permissions.READABLE,
                    value=gatt.CharacteristicValue(
                        read=lambda _: b"read_only",
                        write=self._reject_write,
                    ),
                ),
                gatt.Characteristic(
                    uuid=self._PERM_CONTAINER_CHAR_UUID,
                    properties=gatt.Characteristic.Properties.READ
                    | gatt.Characteristic.Properties.WRITE,
                    permissions=gatt.Characteristic.Permissions.READABLE
                    | gatt.Characteristic.Permissions.WRITEABLE,
                    descriptors=[
                        gatt.Descriptor(
                            self._PERM_WRITE_ONLY_DESC_UUID,
                            gatt.Attribute.Permissions.WRITEABLE,
                            value=gatt.CharacteristicValue(
                                read=self._reject_read,
                                write=lambda _, __: None,
                            ),
                        ),
                        gatt.Descriptor(
                            self._PERM_READ_ONLY_DESC_UUID,
                            gatt.Attribute.Permissions.READABLE,
                            value=gatt.CharacteristicValue(
                                read=lambda _: b"read_only_desc",
                                write=self._reject_write,
                            ),
                        ),
                    ],
                ),
            ],
        )
    )

    # 8. MTU Service
    self._ref_mtu_char_value = b""

    def on_write_mtu(connection: device.Connection, value: bytes) -> None:
      del connection
      self._ref_mtu_char_value = value

    self.ref.device.add_service(
        gatt.Service(
            uuid=self._MTU_SERVICE_UUID,
            characteristics=[
                gatt.Characteristic(
                    uuid=self._MTU_CHAR_UUID,
                    properties=gatt.Characteristic.Properties.READ
                    | gatt.Characteristic.Properties.WRITE,
                    permissions=gatt.Characteristic.Permissions.READABLE
                    | gatt.Characteristic.Permissions.WRITEABLE,
                    value=gatt.CharacteristicValue(
                        read=lambda connection: self._ref_mtu_char_value,
                        write=on_write_mtu,
                    ),
                )
            ],
        )
    )

    # 9. Reliable Write Service
    self.ref.device.add_service(
        gatt.Service(
            uuid=self._RELIABLE_SERVICE_UUID,
            characteristics=[
                gatt.Characteristic(
                    uuid=self._RELIABLE_CHAR_UUID,
                    properties=gatt.Characteristic.Properties.READ
                    | gatt.Characteristic.Properties.WRITE,
                    permissions=gatt.Characteristic.Permissions.READABLE
                    | gatt.Characteristic.Permissions.WRITEABLE,
                    value=b"initial_reliable_value",
                )
            ],
        )
    )

  @navi_test_base.named_parameterized(
      secure=_Variant.SECURE,
      insecure=_Variant.INSECURE,
  )
  async def test_gatt_client_verifier(self, variant: _Variant) -> None:
    """Runs GATT client verifier tests.

    Test steps:
      1. Establish GATT connection (secure or insecure based on variant).
      2. Verify Service Discovery.
      3. Verify Characteristic Read/Write (including permission containers).
      4. Verify Descriptor Read/Write.
      5. Verify Reliable Write.
      6. Verify PHY Read/Update.
      7. Verify Connection Priority.
      8. Verify Service Changed Indication.

    Args:
      variant: Secure or Insecure connection variant.
    """
    if variant == _Variant.INSECURE:
      # TODO: b/537253189 - Skip insecure tests for now.
      self.skipTest("b/537253189 - Skip insecure tests for now.")

    self._setup_ref_gatt_services()

    secure_connection = variant == _Variant.SECURE
    gatt_client = await self._establish_gatt_connection(
        secure=secure_connection
    )

    # TODO: b/551910700 - Split this test method into dedicated methods.
    with self.subTest("Service Discovery"):
      self.logger.info("=== SubTest: Service Discovery ===")
      await self._verify_service_discovery(gatt_client)

    services = await gatt_client.get_services()
    write_char = self._find_characteristic(services, self._WRITE_CHAR_UUID)
    read_char = self._find_characteristic(services, self._READ_CHAR_UUID)
    auth_char = self._find_characteristic(services, self._AUTH_READ_CHAR_UUID)
    desc_char = self._find_characteristic(services, self._DESC_CHAR_UUID)
    perm_write_only_char = self._find_characteristic(
        services, self._PERM_WRITE_ONLY_CHAR_UUID
    )
    perm_read_only_char = self._find_characteristic(
        services, self._PERM_READ_ONLY_CHAR_UUID
    )
    perm_container_char = self._find_characteristic(
        services, self._PERM_CONTAINER_CHAR_UUID
    )

    with self.subTest("Characteristic Read"):
      self.logger.info("=== SubTest: Characteristic Read ===")
      await self._verify_char_read(
          gatt_client, read_char.handle, self._ref_read_char_value
      )

    with self.subTest("Characteristic Write"):
      self.logger.info("=== SubTest: Characteristic Write ===")
      await self._verify_char_write(gatt_client, write_char.handle)

    with self.subTest("Descriptor Read/Write"):
      self.logger.info("=== SubTest: Descriptor Read/Write ===")
      await self._verify_descriptor_read_write(gatt_client, desc_char.handle)

    with self.subTest("Permission Rejection"):
      self.logger.info("=== SubTest: Permission Rejection ===")
      await self._verify_permission_rejection(
          gatt_client,
          perm_write_only_char.handle,
          perm_read_only_char.handle,
          perm_container_char.handle,
      )

    if variant == _Variant.INSECURE:
      with self.subTest("Encrypted Characteristic Rejection"):
        self.logger.info("=== SubTest: Encrypted Characteristic Rejection ===")
        await self._verify_encrypted_char_rejection(
            gatt_client, auth_char.handle
        )
    else:
      with self.subTest("Encrypted Characteristic Read (Paired)"):
        self.logger.info(
            "=== SubTest: Encrypted Characteristic Read (Paired) ==="
        )
        await self._verify_char_read(
            gatt_client, auth_char.handle, self._ref_auth_char_value
        )

    self.logger.info("Closing and re-establishing GATT connection...")
    await gatt_client.disconnect()
    gatt_client.close()
    gatt_client = await self._establish_gatt_connection(
        secure=secure_connection
    )
    services = await gatt_client.discover_services()
    sub_char = self._find_characteristic(services, self._SUB_CHAR_UUID)
    mtu_char = self._find_characteristic(services, self._MTU_CHAR_UUID)
    reliable_char = self._find_characteristic(
        services, self._RELIABLE_CHAR_UUID
    )

    with self.subTest("Subscription (Notification)"):
      self.logger.info("=== SubTest: Subscription (Notification) ===")
      await self._verify_subscription_notification(gatt_client, sub_char.handle)

    with self.subTest("Subscription (Indication)"):
      self.logger.info("=== SubTest: Subscription (Indication) ===")
      await self._verify_subscription_indication(gatt_client, sub_char.handle)

    with self.subTest("MTU Behavior (Default 23)"):
      self.logger.info("=== SubTest: MTU Behavior (Default 23) ===")
      await self._verify_mtu_behavior_default(gatt_client, mtu_char.handle)

    with self.subTest("MTU Exchange & Write MTU 512"):
      self.logger.info("=== SubTest: MTU Exchange & Write MTU 512 ===")
      await self._verify_mtu_exchange_and_write(gatt_client, mtu_char.handle)

    with self.subTest("Reliable Write"):
      self.logger.info("=== SubTest: Reliable Write ===")
      await self._verify_reliable_write(gatt_client, reliable_char.handle)

    with self.subTest("PHY Read/Update"):
      self.logger.info("=== SubTest: PHY Read/Update ===")
      await self._verify_phy_read_update(gatt_client)

    with self.subTest("Connection Priority"):
      self.logger.info("=== SubTest: Connection Priority ===")
      await self._verify_connection_priority(gatt_client)

    with self.subTest("Service Changed Indication"):
      self.logger.info("=== SubTest: Service Changed Indication ===")
      await self._verify_service_changed(gatt_client)

  # --- Helper Verification Methods ---

  async def _verify_service_discovery(
      self, gatt_client: bl4a_api.GattClient
  ) -> None:
    self.logger.info("[DUT] Discover services.")
    services = await gatt_client.discover_services()

    self.logger.info("[DUT] Check discovered services.")
    primary_service = next(
        (
            service
            for service in services
            if service.uuid == self._DISCOVER_SERVICE_UUID
        ),
        None,
    )
    self.assertIsNotNone(primary_service, "Cannot find primary service.")

    self.assertLen(primary_service.included_services, 1)
    (included_service,) = primary_service.included_services
    self.assertEqual(
        included_service.type,
        android_constants.GattServiceType.SECONDARY,
    )
    self.assertEqual(included_service.uuid, self._INCLUDED_SERVICE_UUID)

  async def _verify_char_read(
      self,
      gatt_client: bl4a_api.GattClient,
      handle: int,
      expected_value: bytes,
  ) -> None:
    self.logger.info("[DUT] Read characteristic value.")
    actual_value = await gatt_client.read_characteristic(handle)
    self.assertEqual(expected_value, actual_value)

  async def _verify_char_write(
      self, gatt_client: bl4a_api.GattClient, handle: int
  ) -> None:
    ref_char = self._find_ref_characteristic(self._WRITE_CHAR_UUID)
    self.assertIsNotNone(ref_char)
    assert ref_char is not None

    # 1. Write with response
    expected_value = b"write_val_resp"
    self.logger.info("[DUT] Write characteristic value (with response).")
    await gatt_client.write_characteristic(
        handle,
        expected_value,
        android_constants.GattWriteType.DEFAULT,
    )
    self.assertEqual(ref_char.value, expected_value)

    # 2. Write without response
    expected_value_no_resp = b"write_val_no_resp"
    self.logger.info("[DUT] Write characteristic value (without response).")
    write_event = asyncio.Event()
    ref_char.once(ref_char.EVENT_WRITE, lambda *_: write_event.set())
    await gatt_client.write_characteristic(
        handle,
        expected_value_no_resp,
        android_constants.GattWriteType.NO_RESPONSE,
    )
    await asyncio.wait_for(
        write_event.wait(), timeout=_DEFAULT_STEP_TIMEOUT_SECONDS
    )
    self.assertEqual(ref_char.value, expected_value_no_resp)

    # Consume the onCharacteristicWrite callback generated by Android
    await asyncio.to_thread(
        gatt_client.handler.waitAndGet,
        "GATT_CHARACTERISTIC_WRITE",
        timeout=_DEFAULT_STEP_TIMEOUT_SECONDS,
    )

  async def _verify_descriptor_read_write(
      self, gatt_client: bl4a_api.GattClient, char_handle: int
  ) -> None:
    # Read Descriptor
    self.logger.info("[DUT] Read descriptor.")
    actual_value = await gatt_client.read_descriptor(
        char_handle, self._DESC_UUID
    )
    self.assertEqual(self._ref_desc_value, actual_value)

    # Write Descriptor
    new_value = b"new_desc_val"
    self.logger.info("[DUT] Write descriptor.")
    await gatt_client.write_descriptor(char_handle, self._DESC_UUID, new_value)
    self.assertEqual(self._ref_desc_value, new_value)

  async def _verify_permission_rejection(
      self,
      gatt_client: bl4a_api.GattClient,
      write_only_handle: int,
      read_only_handle: int,
      container_handle: int,
  ) -> None:
    # 1. Read write-only char -> should fail
    self.logger.info("[DUT] Attempt to read write-only characteristic.")
    with self.assertRaises(signals.TestFailure):
      await gatt_client.read_characteristic(write_only_handle)

    # 2. Write read-only char -> should fail
    self.logger.info("[DUT] Attempt to write read-only characteristic.")
    with self.assertRaises(signals.TestFailure):
      await gatt_client.write_characteristic(
          read_only_handle, b"fail", android_constants.GattWriteType.DEFAULT
      )

    # 3. Read write-only desc -> should fail
    self.logger.info("[DUT] Attempt to read write-only descriptor.")
    with self.assertRaises(signals.TestFailure):
      await gatt_client.read_descriptor(
          container_handle, self._PERM_WRITE_ONLY_DESC_UUID
      )

    # 4. Write read-only desc -> should fail
    self.logger.info("[DUT] Attempt to write read-only descriptor.")
    with self.assertRaises(signals.TestFailure):
      await gatt_client.write_descriptor(
          container_handle, self._PERM_READ_ONLY_DESC_UUID, b"fail"
      )

  async def _verify_encrypted_char_rejection(
      self, gatt_client: bl4a_api.GattClient, handle: int
  ) -> None:
    self.logger.info(
        "[DUT] Attempt to read encrypted characteristic before pairing."
    )
    original_factory = self.ref.device.pairing_config_factory
    self.ref.device.pairing_config_factory = lambda _: pairing.PairingConfig(
        delegate=RejectingPairingDelegate()
    )
    try:
      with self.assertRaises((signals.TestFailure, snippet_errors.Error)):
        await gatt_client.read_characteristic(handle)
      self.logger.info("Read failed as expected.")
    finally:
      self.ref.device.pairing_config_factory = original_factory
      self.ref.device.smp_manager.sessions.clear()

  async def _verify_subscription_notification(
      self, gatt_client: bl4a_api.GattClient, handle: int
  ) -> None:
    self.logger.info("[DUT] Subscribe to characteristic notifications.")
    await gatt_client.subscribe_characteristic_notifications(handle)

    self.logger.info("[REF] Notify subscribers.")
    expected_value = b"notified_value"
    assert self._ref_sub_char is not None
    await self.ref.device.notify_subscribers(self._ref_sub_char, expected_value)

    self.logger.info("[DUT] Verify notifications arrived.")
    await gatt_client.wait_for_event(
        bl4a_api.GattCharacteristicChanged(
            address=self.ref.random_address,
            handle=handle,
            value=expected_value,
        ),
    )

  async def _subscribe_characteristic_indications(
      self, gatt_client: bl4a_api.GattClient, characteristic_handle: int
  ) -> None:
    self.assertTrue(
        gatt_client.snippet.gattSubscribeCharacteristic(
            gatt_client.handler.callback_id,
            characteristic_handle,
            True,
        ),
        "Unable to subscribe characteristic.",
    )
    await gatt_client.write_descriptor(
        characteristic_handle,
        "00002902-0000-1000-8000-00805f9b34fb",
        bytes(android_constants.GattDescriptorValue.ENABLE_INDICATION),
    )

  async def _verify_subscription_indication(
      self, gatt_client: bl4a_api.GattClient, handle: int
  ) -> None:
    await self._subscribe_characteristic_indications(gatt_client, handle)

    self.logger.info("[REF] Indicate subscribers.")
    expected_value = b"indicated_value"
    assert self._ref_sub_char is not None
    await self.ref.device.indicate_subscribers(
        self._ref_sub_char, expected_value
    )

    self.logger.info("[DUT] Verify indications arrived.")
    await gatt_client.wait_for_event(
        bl4a_api.GattCharacteristicChanged(
            address=self.ref.random_address,
            handle=handle,
            value=expected_value,
        ),
    )

  async def _verify_mtu_behavior_default(
      self, gatt_client: bl4a_api.GattClient, handle: int
  ) -> None:
    value_512 = bytes([i % 256 for i in range(512)])
    self.logger.info("[DUT] Write 512 bytes with default MTU 23 (Long Write).")
    self._ref_gatt_server.execute_write_event.clear()
    await gatt_client.write_characteristic(
        handle, value_512, android_constants.GattWriteType.DEFAULT
    )
    await self._ref_gatt_server.wait_for_execute_write()
    self.assertEqual(self._ref_mtu_char_value, value_512)

  async def _verify_mtu_exchange_and_write(
      self, gatt_client: bl4a_api.GattClient, handle: int
  ) -> None:
    self.logger.info("[DUT] Request MTU 512.")
    negotiated_mtu = await gatt_client.request_mtu(512)
    self.assertGreaterEqual(negotiated_mtu, 512)

    value_512 = bytes([i % 256 for i in range(512)])
    self.logger.info("[DUT] Write 512 bytes with MTU >= 512.")
    await gatt_client.write_characteristic(
        handle, value_512, android_constants.GattWriteType.DEFAULT
    )
    self.assertEqual(self._ref_mtu_char_value, value_512)

  async def _verify_reliable_write(
      self, gatt_client: bl4a_api.GattClient, handle: int
  ) -> None:
    # 1. Abort Test
    self.logger.info("[DUT] Start reliable write (Abort test).")
    await gatt_client.begin_reliable_write()

    abort_value = b"reliable_abort"
    await gatt_client.write_characteristic(
        handle, abort_value, android_constants.GattWriteType.DEFAULT
    )

    ref_char = self._find_ref_characteristic(self._RELIABLE_CHAR_UUID)
    self.assertIsNotNone(ref_char)
    assert ref_char is not None
    self.assertEqual(ref_char.value, b"initial_reliable_value")

    self.logger.info("[DUT] Abort reliable write.")
    self._ref_gatt_server.execute_write_event.clear()
    await gatt_client.abort_reliable_write()
    await self._ref_gatt_server.wait_for_execute_write()

    self.assertEqual(ref_char.value, b"initial_reliable_value")

    # 2. Commit Test
    self.logger.info("[DUT] Start reliable write (Commit test).")
    await gatt_client.begin_reliable_write()

    commit_value = b"reliable_commit"
    await gatt_client.write_characteristic(
        handle, commit_value, android_constants.GattWriteType.DEFAULT
    )

    self.assertEqual(ref_char.value, b"initial_reliable_value")

    self.logger.info("[DUT] Execute reliable write.")
    self._ref_gatt_server.execute_write_event.clear()
    await gatt_client.execute_reliable_write()
    await self._ref_gatt_server.wait_for_execute_write()

    self.assertEqual(ref_char.value, commit_value)

  async def _verify_phy_read_update(
      self, gatt_client: bl4a_api.GattClient
  ) -> None:
    self.logger.info("[DUT] Set preferred PHY to 1M.")
    tx_phy, rx_phy = await gatt_client.set_preferred_phy(
        android_constants.Phy.LE_1M,
        android_constants.Phy.LE_1M,
        android_constants.CodedPhyOption.NO_PREFERRED,
    )
    self.assertEqual(tx_phy, android_constants.Phy.LE_1M)
    self.assertEqual(rx_phy, android_constants.Phy.LE_1M)

  async def _verify_connection_priority(
      self, gatt_client: bl4a_api.GattClient
  ) -> None:
    connections = list(self.ref.device.connections.values())
    self.assertLen(connections, 1)
    conn = connections[0]

    self.logger.info("[DUT] Request HIGH priority.")
    update_event_high = asyncio.Event()
    conn.once(conn.EVENT_CONNECTION_PARAMETERS_UPDATE, update_event_high.set)
    await gatt_client.request_connection_priority(
        android_constants.ConnectionPriority.HIGH
    )
    await asyncio.wait_for(
        update_event_high.wait(), timeout=_DEFAULT_STEP_TIMEOUT_SECONDS
    )
    interval_high = conn.parameters.connection_interval
    self.logger.info("Interval High: %s", interval_high)

    self.logger.info("[DUT] Request LOW_POWER priority.")
    update_event_low = asyncio.Event()
    conn.once(conn.EVENT_CONNECTION_PARAMETERS_UPDATE, update_event_low.set)
    await gatt_client.request_connection_priority(
        android_constants.ConnectionPriority.LOW_POWER
    )
    await asyncio.wait_for(
        update_event_low.wait(), timeout=_DEFAULT_STEP_TIMEOUT_SECONDS
    )
    interval_low = conn.parameters.connection_interval
    self.logger.info("Interval Low: %s", interval_low)

    self.assertGreater(interval_low, interval_high)

  async def _verify_service_changed(
      self, gatt_client: bl4a_api.GattClient
  ) -> None:
    self.logger.info("[DUT] Manually subscribe to Service Changed.")
    services = await gatt_client.get_services()
    gatt_service = next(
        (
            s
            for s in services
            if s.uuid == "00001801-0000-1000-8000-00805f9b34fb"
        ),
        None,
    )
    self.assertIsNotNone(gatt_service, "GATT service not found.")
    assert gatt_service is not None
    sc_char = next(
        (
            c
            for c in gatt_service.characteristics
            if c.uuid == "00002a05-0000-1000-8000-00805f9b34fb"
        ),
        None,
    )
    self.assertIsNotNone(sc_char, "Service Changed characteristic not found.")
    assert sc_char is not None
    await self._subscribe_characteristic_indications(
        gatt_client, sc_char.handle
    )

    self.logger.info("[REF] Send Service Changed indication.")
    self.assertIsNotNone(self.ref.device.gatt_service)
    assert self.ref.device.gatt_service is not None
    self.assertIsNotNone(
        self.ref.device.gatt_service.service_changed_characteristic
    )
    assert (
        self.ref.device.gatt_service.service_changed_characteristic is not None
    )

    await self.ref.device.indicate_subscribers(
        self.ref.device.gatt_service.service_changed_characteristic,
        b"\x01\x00\xff\xff",
    )

    self.logger.info("[DUT] Wait for Service Changed event.")
    await gatt_client.wait_for_event(bl4a_api.GattServiceChanged)
    self.logger.info("Service Changed event received.")


if __name__ == "__main__":
  test_runner.main()
