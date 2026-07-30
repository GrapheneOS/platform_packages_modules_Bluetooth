# Copyright (C) 2025 The Android Open Source Project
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

import contextlib
import threading
from typing import Any

import grpc
from pandora._utils import StreamStream
from pandora.audio_control_grpc import AudioControl
from pandora.audio_control_pb2 import (
    AUDIO_MODE_NORMAL,
    RINGER_MODE_NORMAL,
    RINGER_MODE_SILENT,
)
from pandora.gatt_grpc import GATT
from pandora.hfp_grpc import HFP
from pandora.host_grpc import Host
from pandora.host_pb2 import RANDOM, Connection
from pandora.le_audio_grpc import LeAudio
from pandora.security_grpc import Security, SecurityStorage
from pandora.security_pb2 import LE_LEVEL3, PairingEvent, PairingEventAnswer
from pandora.telecom_grpc import Telecom
from pandora.telecom_pb2 import DIRECTION_INCOMING

from mmi2grpc._helpers import assert_description, match_description
from mmi2grpc._proxy import ProfileProxy
from mmi2grpc._rootcanal import Dongle, RootCanal

IXIT_PHONE_NUMBER = "+19991111234"


class GTBSProxy(ProfileProxy):

    def __init__(self, channel: grpc.Channel, rootcanal: RootCanal) -> None:
        super().__init__(channel)
        self.security_storage: SecurityStorage = SecurityStorage(channel)
        self.rootcanal: RootCanal = rootcanal
        self.gatt: GATT = GATT(channel)
        self.host: Host = Host(channel)
        self.le_audio: LeAudio = LeAudio(channel)
        self.audio_control: AudioControl = AudioControl(channel)
        self.security: Security = Security(channel)
        self.pairing_events: StreamStream[PairingEventAnswer,
                                          PairingEvent] = self.security.OnPairing()
        self.connection: Connection | None = None
        self.hfp: HFP = HFP(channel)
        self.telecom: Telecom = Telecom(channel)

    def test_started(self, test: str, *args: Any, **kwargs: Any) -> str:
        self.rootcanal.select_pts_dongle(Dongle.LAIRD_BL654)
        return "OK"

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.hfp.DeclineCall()
        with contextlib.suppress(Exception):
            self.audio_control.ClearCommunicationDevice()
        with contextlib.suppress(Exception):
            self.audio_control.SetAudioMode(audio_mode=AUDIO_MODE_NORMAL)

    @assert_description
    def IUT_INITIATE_CONNECTION(self, test: str, pts_addr: bytes, **kwargs: Any) -> str:
        """
        Please initiate a GATT connection to the PTS.

        Description: Verify that
        the Implementation Under Test (IUT) can initiate a GATT connect request
        to the PTS.
        """

        self.security_storage.DeleteBond(public=pts_addr)
        self.connection = self.host.ConnectLE(own_address_type=RANDOM, public=pts_addr).connection

        def secure() -> None:
            self.security.Secure(connection=self.connection, le=LE_LEVEL3)

        threading.Thread(target=secure, daemon=True).start()
        return "OK"

    @match_description
    def _mmi_2004(self, pts_addr: bytes, passkey: str, **kwargs: Any) -> str:
        """
        Please confirm that 6 digit number is matched with (?P<passkey>[0-9]+).
        """

        for event in self.pairing_events:
            if event.address == pts_addr and event.numeric_comparison == int(passkey):
                self.pairing_events.send(PairingEventAnswer(
                    event=event,
                    confirm=True,
                ))
                return "OK"

        raise AssertionError(
            f"Passkey {passkey} not matched with any pairing event for {pts_addr}.")

    @assert_description
    def _mmi_101(self, **kwargs: Any) -> str:
        """
        Please generate incoming call from the Server.
        """
        if self.audio_control.GetRingerMode().ringer_mode != RINGER_MODE_NORMAL:
            self.audio_control.SetRingerMode(ringer_mode=RINGER_MODE_NORMAL)
        self.telecom.CreateConnection(number=str(IXIT_PHONE_NUMBER), direction=DIRECTION_INCOMING)

        return "OK"

    @assert_description
    def IUT_SEND_NOTIFICATION(self, **kwargs: Any) -> str:
        """
        Please send notifications for Characteristic '0x006F, 0x007A, 0x007D, '
        to the PTS.
        """

        return "OK"

    @match_description
    def _mmi_118(self, test: str, characteristic_name: str, handle: str, **kwargs: Any) -> str:
        r"""
        Please update (?P<characteristic_name>.*) characteristic\(Handle = (?P<handle>\S*)\) and
        send a notification containing the updated value of the characteristic.
        """
        if test == "GTBS/SR/SPN/BV-04-C":
            if self.audio_control.GetRingerMode().ringer_mode != RINGER_MODE_NORMAL:
                self.audio_control.SetRingerMode(ringer_mode=RINGER_MODE_NORMAL)
            else:
                self.audio_control.SetRingerMode(ringer_mode=RINGER_MODE_SILENT)
        elif test in ["GTBS/SR/SPN/BV-01-C", "GTBS/SR/SPN/BV-02-C"]:
            self.telecom.CreateConnection(number=str(IXIT_PHONE_NUMBER),
                                          direction=DIRECTION_INCOMING)
        return "OK"
