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

"""Tests for RFCOMM Profile in Client and Server roles."""

from __future__ import annotations

import asyncio
import contextlib
import enum

from bumble import core
from bumble import device
from bumble import pairing
from bumble import rfcomm
from bumble import smp
from mobly import test_runner
from typing_extensions import override

from navi.tests import navi_test_base
from navi.utils import bl4a_api


_DEFAULT_STEP_TIMEOUT_SECONDS = 10.0
_TRANSMISSION_TIMEOUT_SECONDS = 30.0
_NUM_OF_TRANSMISSION_ITERATIONS = 11

_SECURE_UUID = "8591d757-18ee-45e1-9b12-92875d06ba23"
_INSECURE_UUID = "301c214f-91a2-43bf-a795-09d1198a81a7"
_RFCOMM_SERVICE_RECORD_HANDLE = 1

_PairingDelegate = pairing.PairingDelegate


@enum.unique
class _Variant(enum.Enum):
  """An enumeration representing connection security mode."""

  SECURE = "secure"
  INSECURE = "insecure"


def pairing_config_factory(
    connection: device.Connection,
) -> pairing.PairingConfig:
  del connection  # Unused.
  return pairing.PairingConfig(
      delegate=_PairingDelegate(
          io_capability=(
              _PairingDelegate.IoCapability.DISPLAY_OUTPUT_AND_YES_NO_INPUT
          )
      )
  )


class RfcommTest(navi_test_base.TwoDevicesTestBase):
  """Integration tests for DUT RFCOMM client and server connectivity."""

  @override
  async def async_setup_test(self) -> None:
    await super().async_setup_test()

    self.ref.device.pairing_config_factory = pairing_config_factory
    self.ref.device.l2cap_channel_manager.deregister_fixed_channel(
        smp.SMP_BR_CID
    )
    self.ref.device.sdp_service_records.clear()
    # Register a dummy SDP record to prevent SDP discovery failure on the DUT,
    # which can block/delay bonding completion on some devices.
    self.ref.device.sdp_service_records[0x00010001] = (
        rfcomm.make_service_sdp_records(
            service_record_handle=0x00010001,
            channel=1,
            uuid=core.UUID("12345678-1234-5678-1234-567812345678"),
        )
    )

  async def _setup_pairing(self) -> None:
    self.logger.info("Starting pairing between DUT and REF.")
    ref_dut_acl = await self.classic_connect_and_pair()

    with self.dut.bl4a.register_callback(bl4a_api.Module.ADAPTER) as dut_cb:
      await ref_dut_acl.disconnect()
      self.logger.info("[DUT] Wait for disconnected.")
      await dut_cb.wait_for_event(bl4a_api.AclDisconnected)

  @navi_test_base.named_parameterized(
      secure=_Variant.SECURE,
      insecure=_Variant.INSECURE,
  )
  async def test_rfcomm_client_message_loop(self, variant: _Variant) -> None:
    """Tests message passing sequence via RFCOMM Client on DUT.

    Test steps:
      1. Setup pairing between DUT and REF.
      2. Start RFCOMM server on REF with selected UUID.
      3. Connect RFCOMM client from DUT to REF.
      4. Transmit and verify messages between DUT and REF.
      5. Disconnect RFCOMM.

    Args:
      variant: Secure or Insecure RFCOMM protocol variant.
    """
    await self._setup_pairing()

    selected_uuid = (
        _SECURE_UUID if variant is _Variant.SECURE else _INSECURE_UUID
    )
    self.logger.info("[REF] Starting RFCOMM Server with UUID %s", selected_uuid)

    ref_accept_future = asyncio.get_running_loop().create_future()
    channel = rfcomm.Server(self.ref.device).listen(
        acceptor=ref_accept_future.set_result
    )
    self.ref.device.sdp_service_records[_RFCOMM_SERVICE_RECORD_HANDLE] = (
        rfcomm.make_service_sdp_records(
            service_record_handle=_RFCOMM_SERVICE_RECORD_HANDLE,
            channel=channel,
            uuid=core.UUID(selected_uuid),
        )
    )

    self.logger.info("[DUT] Initiating RFCOMM client connection.")
    async with self.assert_not_timeout(_DEFAULT_STEP_TIMEOUT_SECONDS):
      ref_dut_dlc, dut_ref_dlc = await asyncio.gather(
          ref_accept_future,
          self.dut.bl4a.create_rfcomm_channel(
              address=self.ref.address,
              secure=variant is _Variant.SECURE,
              uuid=selected_uuid,
          ),
      )
    ref_reader = asyncio.StreamReader()
    ref_dut_dlc.sink = ref_reader.feed_data
    ref_dut_dlc.on("close", ref_reader.feed_eof)

    self.logger.info("Starting Message Passing Protocol.")
    async with self.assert_not_timeout(_TRANSMISSION_TIMEOUT_SECONDS):
      for i in range(_NUM_OF_TRANSMISSION_ITERATIONS):
        with self.subTest(f"Message round-trip {i}"):
          test_message_to_ref = f"Message {i} to REF".encode()
          self.logger.info("[DUT] Write message %d", i)
          await dut_ref_dlc.write(test_message_to_ref)

          ref_received = await ref_reader.readexactly(len(test_message_to_ref))
          self.logger.info("[REF] Received: %s", ref_received)
          self.assertEqual(ref_received, test_message_to_ref)

          test_message_to_dut = f"Message {i} to DUT".encode()
          self.logger.info("[REF] Write message %d", i)
          ref_dut_dlc.write(test_message_to_dut)

          dut_received = await dut_ref_dlc.read(len(test_message_to_dut))
          self.logger.info("[DUT] Received: %s", dut_received)
          self.assertEqual(dut_received, test_message_to_dut)

    async with self.assert_not_timeout(_DEFAULT_STEP_TIMEOUT_SECONDS):
      self.logger.info("Disconnecting RFCOMM.")
      await ref_dut_dlc.disconnect()
      await dut_ref_dlc.close()

  @navi_test_base.named_parameterized(
      secure=_Variant.SECURE,
      insecure=_Variant.INSECURE,
  )
  async def test_rfcomm_server_message_loop(self, variant: _Variant) -> None:
    """Tests message passing sequence via RFCOMM Server on DUT.

    Test steps:
      1. Setup pairing between DUT and REF.
      2. Start RFCOMM server on DUT with selected UUID.
      3. Connect RFCOMM client from REF to DUT.
      4. Transmit and verify messages between REF and DUT
      5. Disconnect RFCOMM.

    Args:
      variant: Secure or Insecure RFCOMM protocol variant.
    """
    await self._setup_pairing()

    selected_uuid = (
        _SECURE_UUID if variant is _Variant.SECURE else _INSECURE_UUID
    )
    self.logger.info("[DUT] Starting RFCOMM Server with UUID %s", selected_uuid)

    with self.dut.bl4a.create_rfcomm_server(
        selected_uuid,
        secure=(variant is _Variant.SECURE),
    ) as server:
      self.logger.info("[REF] Initiating ACL connect and RFCOMM client.")
      async with self.assert_not_timeout(_DEFAULT_STEP_TIMEOUT_SECONDS):
        ref_dut_acl = await self.ref.device.connect(
            str(self.dut.address),
            transport=core.BT_BR_EDR_TRANSPORT,
        )
        await ref_dut_acl.authenticate()
        await ref_dut_acl.encrypt(True)

      self.logger.info("[REF] Finding channel for UUID %s.", selected_uuid)
      async with self.assert_not_timeout(_DEFAULT_STEP_TIMEOUT_SECONDS):
        channel = await rfcomm.find_rfcomm_channel_with_uuid(
            ref_dut_acl, selected_uuid
        )
      self.assertIsNotNone(
          channel, f"Failed to find RFCOMM channel for UUID {selected_uuid}"
      )

      async with self.assert_not_timeout(_DEFAULT_STEP_TIMEOUT_SECONDS):
        ref_rfcomm = await rfcomm.Client(ref_dut_acl).start()
        ref_dut_dlc, dut_ref_dlc = await asyncio.gather(
            ref_rfcomm.open_dlc(channel),
            server.accept(),
        )

      # Configure Bumble sink with standard StreamReader.
      ref_reader = asyncio.StreamReader()
      ref_dut_dlc.sink = ref_reader.feed_data
      ref_dut_dlc.on("close", ref_reader.feed_eof)

      self.logger.info("Starting Message Passing Protocol.")
      async with self.assert_not_timeout(_TRANSMISSION_TIMEOUT_SECONDS):
        for i in range(_NUM_OF_TRANSMISSION_ITERATIONS):
          with self.subTest(f"Message round-trip {i}"):
            test_message_to_dut = f"Message {i} to DUT".encode()
            self.logger.info("[REF] Write message %d", i)
            ref_dut_dlc.write(test_message_to_dut)

            dut_received = await dut_ref_dlc.read(len(test_message_to_dut))
            self.logger.info("[DUT] Receive message %d", i)
            self.assertEqual(dut_received, test_message_to_dut)

            test_message_to_ref = f"Message {i} to REF".encode()
            self.logger.info("[DUT] Write message %d", i)
            await dut_ref_dlc.write(test_message_to_ref)

            ref_received = await ref_reader.readexactly(
                len(test_message_to_ref)
            )
            self.logger.info("[REF] Receive message %d", i)
            self.assertEqual(ref_received, test_message_to_ref)

      async with self.assert_not_timeout(_DEFAULT_STEP_TIMEOUT_SECONDS):
        self.logger.info("Disconnecting RFCOMM.")
        await ref_dut_dlc.disconnect()
        await dut_ref_dlc.close()


if __name__ == "__main__":
    test_runner.main()
