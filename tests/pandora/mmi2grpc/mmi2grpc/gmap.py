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
from pandora._utils import Stream, StreamStream
from pandora.audio_control_grpc import AudioControl
from pandora.audio_control_pb2 import (
    AUDIO_MODE_IN_COMMUNICATION,
    AUDIO_MODE_NORMAL,
)
from pandora.gatt_grpc import GATT
from pandora.host_grpc import Host
from pandora.host_pb2 import PUBLIC, RANDOM, AdvertiseResponse, Connection
from pandora.le_audio_grpc import LeAudio
from pandora.le_audio_pb2 import (
    AUDIO_SOURCE_VOICE_PERFORMANCE,
    AUDIO_USAGE_GAME,
)
from pandora.mediaplayer_grpc import MediaPlayer
from pandora.mediaplayer_pb2 import REPEAT_ALL
from pandora.security_grpc import Security, SecurityStorage
from pandora.security_pb2 import LE_LEVEL3, PairingEvent, PairingEventAnswer

from mmi2grpc._helpers import assert_description, match_description
from mmi2grpc._proxy import ProfileProxy
from mmi2grpc._rootcanal import Dongle, RootCanal


class GMAPProxy(ProfileProxy):

    def __init__(self, channel: grpc.Channel, rootcanal: RootCanal) -> None:
        super().__init__(channel)
        self.security_storage: SecurityStorage = SecurityStorage(channel)
        self.rootcanal: RootCanal = rootcanal
        self.gatt: GATT = GATT(channel)
        self.host: Host = Host(channel)
        self.le_audio: LeAudio = LeAudio(channel)
        self.audio_control: AudioControl = AudioControl(channel)
        self.mediaplayer: MediaPlayer = MediaPlayer(channel)
        self.security: Security = Security(channel)
        self.pairing_events: StreamStream[PairingEventAnswer,
                                          PairingEvent] = self.security.OnPairing()
        self.connection: Connection | None = None
        self.is_recording_active: bool = False
        self.advertise: Stream[AdvertiseResponse] | None = None

    def test_started(self, test: str, *args: Any, **kwargs: Any) -> str:
        self.rootcanal.select_pts_dongle(Dongle.LAIRD_BL654)
        return "OK"

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.mediaplayer.StopTestPlayback()
        with contextlib.suppress(Exception):
            self.audio_control.StopRecording()
        with contextlib.suppress(Exception):
            self.audio_control.ClearCommunicationDevice()
        with contextlib.suppress(Exception):
            self.audio_control.SetAudioMode(audio_mode=AUDIO_MODE_NORMAL)

    @assert_description
    def _mmi_20100(self, test: str, pts_addr: bytes, **kwargs: Any) -> str:
        """
        Please initiate a GATT connection to the PTS.

        Description: Verify that
        the Implementation Under Test (IUT) can initiate a GATT connect request
        to the PTS.
        """

        self.security_storage.DeleteBond(public=pts_addr)
        self.connection = self.host.ConnectLE(own_address_type=RANDOM, public=pts_addr).connection

        def secure() -> None:
            assert self.connection is not None
            self.security.Secure(connection=self.connection, le=LE_LEVEL3)

        threading.Thread(target=secure, daemon=True).start()
        return "OK"

    @match_description
    def _mmi_2004(self, pts_addr: bytes, passkey: str, **kwargs: Any) -> str:
        r"""
        Please confirm that 6 digit number is matched with (?P<passkey>[0-9]+).
        """

        for event in self.pairing_events:
            if event.address == pts_addr and event.numeric_comparison == int(passkey):
                self.pairing_events.send(PairingEventAnswer(
                    event=event,
                    confirm=True,
                ))
                return "OK"

        assert False

    @assert_description
    def _mmi_2000(self, pts_addr: bytes, **kwargs: Any) -> str:
        """
        Please enter the secure ID.
        """

        for event in self.pairing_events:
            if event.address == pts_addr and event.passkey_entry_notification:
                return str(event.passkey_entry_notification)

        raise AssertionError(f"Passkey entry notification not matched for {pts_addr.hex()}.")

    MMI_VERIFY_SECURE_ID = _mmi_2000

    @match_description
    def _mmi_20106(self, test: str, characteristic_name: str, type: str, **kwargs: Any) -> str:
        r"""
        Please write to Client Characteristic Configuration Descriptor
        of (?P<characteristic_name>(ASE Control Point|Sink Audio Stream Endpoint|Active Preset Index))
        characteristic to enable (?P<type>(notification|indication)).
        """

        return "OK"

    @match_description
    def _mmi_311(self, num_ases: int, ase_role: str, **kwargs: Any) -> str:
        r"""
        Please configure (?P<num_ases>\d) (?P<ase_role>SINK|SOURCE) ASE[s]? with Config Setting: .
        After that, configure
        to streaming state.
        """

        self.log(f"ASE role: {ase_role}")
        assert self.connection is not None
        self.le_audio.Open(connection=self.connection)
        if "SINK" in ase_role:
            self.mediaplayer.SetRepeatMode(mode=REPEAT_ALL)
            self.mediaplayer.StartTestPlayback(audio_usage=AUDIO_USAGE_GAME)
        elif "SOURCE" in ase_role:
            self.audio_control.SetAudioMode(audio_mode=AUDIO_MODE_IN_COMMUNICATION)
            self.audio_control.SetCommunicationDevice(connection=self.connection)
            self.audio_control.StartRecording(
                connection=self.connection,
                audio_source=AUDIO_SOURCE_VOICE_PERFORMANCE,
            )
            self.is_recording_active = True
        else:
            assert False

        return "OK"

    @match_description
    def _mmi_313(self, num_sink_ases: int, num_source_ases: int, **kwargs: Any) -> str:
        r"""
        Please configure (?P<num_sink_ases>\d) SINK and (?P<num_source_ases>\d) SOURCE ASE with Config Setting: .
        After
        that, configure both ASEes to streaming state.
        """

        assert self.connection is not None

        def run_bidirectional() -> None:
            self.le_audio.Open(connection=self.connection)
            self.audio_control.SetAudioMode(audio_mode=AUDIO_MODE_IN_COMMUNICATION)
            self.audio_control.SetCommunicationDevice(connection=self.connection)
            self.audio_control.StartRecording(
                connection=self.connection,
                audio_source=AUDIO_SOURCE_VOICE_PERFORMANCE,
            )
            self.is_recording_active = True
            self.mediaplayer.SetRepeatMode(mode=REPEAT_ALL)
            self.mediaplayer.StartTestPlayback(
                audio_usage=AUDIO_USAGE_GAME,
                metadata_tag="VX_AOSP_BIDIRECTIONAL",
            )

        threading.Thread(target=run_bidirectional, daemon=True).start()
        return "OK"

    @assert_description
    def _mmi_368(self, **kwargs: Any) -> str:
        """
        After processed audio stream data, please release the audio stream
        """
        with contextlib.suppress(Exception):
            self.mediaplayer.StopTestPlayback()

        if self.is_recording_active:
            with contextlib.suppress(Exception):
                self.audio_control.StopRecording()
            with contextlib.suppress(Exception):
                self.audio_control.ClearCommunicationDevice()
            with contextlib.suppress(Exception):
                self.audio_control.SetAudioMode(audio_mode=AUDIO_MODE_NORMAL)
            self.is_recording_active = False

        return "OK"

    @assert_description
    def _mmi_20001(self, **kwargs: Any) -> str:
        """
        Please prepare IUT into a connectable mode.

        Description: Verify that
        the Implementation Under Test (IUT) can accept GATT connect request from
        PTS.
        """
        self.advertise = self.host.Advertise(
            legacy=True,
            connectable=True,
            own_address_type=PUBLIC,
        )
        return "OK"

    @assert_description
    def _mmi_20002(self, **kwargs: Any) -> str:
        """
        Please take action to send Disconnect Request.

        Description: Verify
        that the Implementation Under Test (IUT) can send Disconnect Request to
        PTS.
        """
        assert self.connection is not None
        self.host.Disconnect(connection=self.connection)
        return "OK"

    @match_description
    def _mmi_20103(self, characteristic_name: str, service_name: str, **kwargs: Any) -> str:
        r"""
        Please take action to discover the (?P<characteristic_name>(Sink PAC|Sink Audio Locations|Source PAC|Source Audio Locations|Available Audio Contexts|Supported Audio Contexts|Sink Audio Stream Endpoint|Source Audio Stream Endpoint|ASE Control Point|Volume State|Volume Control Point|Volume Flags|Offset State|Audio Input State|Active Preset Index|Hearing Aid Features)) characteristic from the (?P<service_name>(Published Audio Capability|Audio Stream Control|Volume Control|Audio Input Control|Coordinated Set Identification|Common Audio|Telephony and Media Audio|Volume Offset Control|Device Time|Hearing Access Service)).
        Discover the primary service if needed.
        Description: Verify that the Implementation Under Test \(IUT\) can send
        Discover All Characteristics command.
        """

        assert self.connection is not None
        self.gatt.DiscoverServices(connection=self.connection, force=False)
        return "OK"

    @match_description
    def _mmi_20105(self, test: str, characteristic_name: str, **kwargs: Any) -> str:
        r"""
        Please take action to read the value of the (?P<characteristic_name>(Sink PAC|Sink Audio Locations|Source PAC|Source Audio Locations|Available Audio Contexts|Supported Audio Contexts|Sink Audio Stream Endpoint|Source Audio Stream Endpoint|ASE Control Point|Volume State|Volume Control Point|Volume Flags|Offset State|Audio Input State|Active Preset Index|Hearing Aid Features))
        characteristic from the (Published Audio Capability|Audio Stream Control|Volume Control|Audio Input Control|Coordinated Set Identification|Common Audio|Telephony and Media Audio|Volume Offset Control|Device Time|Hearing Access Service)
        service.
        Description: Verify that the Implementation Under Test \(IUT\) can send
        Read Characteristic Value Request command.
        """

        assert self.connection is not None
        self.gatt.DiscoverServices(connection=self.connection, force=False)
        return "OK"

    @assert_description
    def _mmi_20108(self, **kwargs: Any) -> str:
        """
        Please send Exchange MTU Request.

        Description: Verify that the
        Implementation Under Test (IUT) can send Exchange MTU Request.
        """

        return "OK"
