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
import re
import threading
from collections.abc import Iterator
from typing import Any

import grpc
from pandora._utils import StreamStream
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
    AUDIO_SOURCE_VOICE_COMMUNICATION,
    AUDIO_USAGE_MEDIA,
    AUDIO_USAGE_NOTIFICATION_RINGTONE,
    GROUP_STREAM_STATUS_STREAMING,
    LE_AUDIO_CONNECTION_POLICY_FORBIDDEN,
)
from pandora.mediaplayer_grpc import MediaPlayer
from pandora.mediaplayer_pb2 import REPEAT_ALL
from pandora.security_grpc import Security, SecurityStorage
from pandora.security_pb2 import LE_LEVEL3, PairingEvent, PairingEventAnswer

from mmi2grpc._helpers import assert_description, match_description
from mmi2grpc._proxy import ProfileProxy
from mmi2grpc._rootcanal import Dongle, RootCanal

ASCS_UUID16 = "184E"


class BAPProxy(ProfileProxy):

    def __init__(self, channel: grpc.Channel, rootcanal: RootCanal) -> None:
        super().__init__(channel)
        self.advertise: Iterator[AdvertiseResponse] | None = None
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

    def test_started(self, test: str, **kwargs: Any) -> str:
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
            f"Passkey {passkey} not matched with any pairing event for {pts_addr.hex()}.")

    @assert_description
    def MMI_VERIFY_SECURE_ID(self, pts_addr: bytes, **kwargs: Any) -> str:
        """
        Please enter the secure ID.
        """

        for event in self.pairing_events:
            if event.address == pts_addr and event.passkey_entry_notification:
                return str(event.passkey_entry_notification)

        raise AssertionError(f"Passkey entry notification not matched for {pts_addr.hex()}.")

    _mmi_2000 = MMI_VERIFY_SECURE_ID

    @match_description
    def _mmi_20106(self, test: str, characteristic_name: str, type: str, **kwargs: Any) -> str:
        """
        Please write to Client Characteristic Configuration Descriptor
        of (?P<characteristic_name>(ASE Control Point|Sink Audio Stream Endpoint|Active Preset Index|Broadcast Receive State|Sink Audio Locations))
        characteristic to enable (?P<type>(notification|indication)).
        """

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
    def MMI_IUT_CONFIRM_ADV(self, **kwargs: Any) -> str:
        """
        Please scan for Advertising Packets and Press OK to confirm receiving
        the ASCS UUID and Available Audio Contexts.
        """

        return "OK"

    @match_description
    def _mmi_20103(self, test: str, **kwargs: Any) -> str:
        r"""
        Please take action to discover the (Sink PAC|Sink Audio Locations|Source PAC|
        |Source Audio Locations|Available Audio Contexts|Supported Audio Contexts|
        |Sink Audio Stream Endpoint|Source Audio Stream Endpoint|ASE Control Point|
        |Broadcast Audio Scan Control Point|Broadcast Receive State) characteristic from the
        (Published Audio Capability|Audio Stream Control|Broadcast Audio Scan).
        Discover the primary service if needed.
        Description: Verify that the Implementation Under Test \(IUT\) can send
        Discover All Characteristics command.
        """
        if "BAP/BA/CGGIT/CHA" in test:
            self.gatt.DiscoverServices(connection=self.connection, force=False)
        else:
            self.gatt.DiscoverServices(connection=self.connection, force=True)
        return "OK"

    @match_description
    def _mmi_20105(self, characteristic_name: str, **kwargs: Any) -> str:
        r"""
        Please take action to read the value of the (?P<characteristic_name>(Sink PAC|Sink Audio Locations|Source PAC|Source Audio Locations|Available Audio Contexts|Supported Audio Contexts|Sink Audio Stream Endpoint|Source Audio Stream Endpoint|ASE Control Point|Broadcast Receive State))
        characteristic from the (Published Audio Capability|Audio Stream Control|Broadcast Audio Scan) service.
        Description: Verify that the Implementation Under Test \(IUT\) can send
        Read Characteristic Value Request command.
        """

        self.gatt.DiscoverServices(connection=self.connection, force=False)
        return "OK"

    @match_description
    def _mmi_20107(self, test: str, characteristic_name: str, handle: str, **kwargs: Any) -> str:
        r"""
        Please send Read Request to read (?P<characteristic_name>.*) characteristic
        with handle = (?P<handle>\S*).
        """

        handle_int = int(handle, base=16)
        self.gatt.ReadCharacteristicFromHandle(
            connection=self.connection,
            handle=handle_int,
        )
        return "OK"

    @assert_description
    def _mmi_20108(self, **kwargs: Any) -> str:
        """
        Please send Exchange MTU Request.

        Description: Verify that the
        Implementation Under Test (IUT) can send Exchange MTU Request.
        """

        return "OK"

    def _mmi_20110(self, **kwargs: Any) -> str:
        description = kwargs.get("description", "")
        m = re.search(r"handle\s+(0x[0-9a-fA-F]+)", description)
        if m and self.connection is not None:
            handle_int = int(m.group(1), 16)
            try:
                self.gatt.WriteAttFromHandle(
                    connection=self.connection,
                    handle=handle_int,
                    value=b"\x01\x00\x00\x00",
                )
            except Exception as e:
                self.log(f"WriteAttFromHandle failed: {e}")
        return "OK"

    def _mmi_20115(self, **kwargs: Any) -> str:
        description = kwargs.get("description", "")
        if "disconnection" in description.lower() or "disconnect" in description.lower():
            if self.connection is not None:
                with contextlib.suppress(Exception):
                    self.host.Disconnect(connection=self.connection)
                self.connection = None
        return "OK"

    @assert_description
    def MMI_IUT_INITIATE_DISCONNECTION(self, **kwargs: Any) -> str:
        """
        Please initiate a GATT disconnection to the PTS.
        """
        if self.connection is not None:
            with contextlib.suppress(Exception):
                self.host.Disconnect(connection=self.connection)
            self.connection = None
        return "OK"

    @assert_description
    def _mmi_20145(self, **kwargs: Any) -> str:
        """
        Please click Yes if IUT support Write Request, otherwise click No.
        """

        return "No"

    @assert_description
    def _mmi_20144(self, **kwargs: Any) -> str:
        """
        Please click Yes if IUT support Write Command(without response),
        otherwise click No.
        """

        return "No"

    def _mmi_20121(self, **kwargs: Any) -> str:
        description = kwargs.get("description", "")
        m = re.search(r"handle\s+(0x[0-9a-fA-F]+)", description)
        if m and self.connection is not None:
            handle_int = int(m.group(1), 16)
            try:
                self.gatt.WriteAttFromHandleWithoutResponse(
                    connection=self.connection,
                    handle=handle_int,
                    value=b"\x01\x00\x00\x00",
                )
            except Exception as e:
                self.log(f"WriteAttFromHandleWithoutResponse failed: {e}")
        return "OK"

    @match_description
    def _mmi_20117(self, opcode: str, **kwargs: Any) -> str:
        r"""
        Please write (?P<opcode>Set Broadcast_Code) operation to
        Broadcast Audio Scan Control Point characteristic.
        """

        return "OK"

    @match_description
    def _mmi_20118(self, opcode: str, **kwargs: Any) -> str:
        r"""
        Please write (?P<opcode>Add Source) operation to
        Broadcast Audio Scan Control Point characteristic.
        """

        return "OK"

    @match_description
    def _mmi_20119(self, opcode: str, **kwargs: Any) -> str:
        r"""
        Please write (?P<opcode>Modify Source) operation to
        Broadcast Audio Scan Control Point characteristic.
        """

        return "OK"

    @match_description
    def _mmi_20200(self, source_type: str, pts_addr: bytes, **kwargs: Any) -> str:
        r"""
        Please take action to select a (?P<source_type>Collocated|Non-collocated) Broadcast Source.
        """

        return "OK"

    @assert_description
    def _mmi_20202(self, **kwargs: Any) -> str:
        """
        Please take action to send Broadcast Audio Scan Control Point
        notification to the PTS.
        """

        return "OK"

    @assert_description
    def _mmi_20204(self, **kwargs: Any) -> str:
        """
        Please take action to accept Request from Upper Tester.
        """

        return "OK"

    @assert_description
    def _mmi_20205(self, **kwargs: Any) -> str:
        """
        Please take action to reject Request from Upper Tester.
        """

        return "OK"

    def _mmi_20206(self, **kwargs: Any) -> str:
        """
        Please verify that for each supported characteristic, attribute handle/UUID pair(s) is returned to the upper tester.Sink PAC: Attribute Handle = 0x00D1 Characteristic Properties = 0x12 Handle = 0x00D2 UUID = 0x2BC9 Sink Audio Locations: Attribute Handle = 0x00D4 Characteristic Properties = 0x1A Handle = 0x00D5 UUID = 0x2BCA Source PAC: Attribute Handle = 0x00D7 Characteristic Properties = 0x12 Handle = 0x00D8 UUID = 0x2BCB Source Audio Locations: Attribute Handle = 0x00DA Characteristic Properties = 0x1A Handle = 0x00DB UUID = 0x2BCC Available Audio Contexts: Attribute Handle = 0x00DD Characteristic Properties = 0x12 Handle = 0x00DE UUID = 0x2BCD Supported Audio Contexts: Attribute Handle = 0x00E0 Characteristic Properties = 0x12 Handle = 0x00E1 UUID = 0x2BCE
        """

        return "OK"

    @assert_description
    def _mmi_20002(self, **kwargs: Any) -> str:
        """
        Please take action to send Disconnect Request.

        Description: Verify
        that the Implementation Under Test (IUT) can send Disconnect Request to
        PTS.
        """
        if self.connection is not None:
            with contextlib.suppress(Exception):
                self.host.Disconnect(connection=self.connection)
            self.connection = None
        return "OK"

    @assert_description
    def MMI_BAP_IUT_START_AUDIO_STREAM_ALLOCATION(self, **kwargs: Any) -> str:
        """
        Please click Ok to start Audio Stream Allocation procedure.
        """

        return "OK"

    @match_description
    def MMI_BAP_IUT_SEND_ASE_CONTROL_POINT_OPCODE(self, opcode: str, **kwargs: Any) -> str:
        r"""
        Please send (?P<opcode>Config Codec|Config QoS|Enable|Receiver Start Ready|Disable|Receiver Stop Ready|Update Metadata|Release)
        operation on the ASE Control Point characteristic.
        """

        return "OK"

    @assert_description
    def MMI_BAP_IUT_START_DISCOVER_AUDIO_CAPABILITIES(self, **kwargs: Any) -> str:
        """
        Please click Ok to start discover Audio Capabilities.
        """

        return "OK"

    @assert_description
    def MMI_BAP_IUT_START_UNICAST_SERVER_DISCOVERY(self, **kwargs: Any) -> str:
        """
        Please click Ok to start discover Audio Stream Endpoint.
        """

        return "OK"

    @assert_description
    def MMI_IUT_DISABLE_LE_AUDIO(self, **kwargs: Any) -> str:
        """
        Please disable LE Audio.
        """
        self.le_audio.LeAudioSetConnectionPolicy(connection=self.connection,
                                                 policy=LE_AUDIO_CONNECTION_POLICY_FORBIDDEN)
        return "OK"

    @match_description
    def MMI_BAP_CONFIGURE_ASE_TO_RELEASING_OR_CODEC_CONFIGURED_STATE(self, state: str,
                                                                     **kwargs: Any) -> str:
        r"""
        Please configure ASE to (?P<state>Releasing|Codec Configured) state.
        """

        return "OK"

    @match_description
    def MMI_BAP_CONFIGURE_ASE_TO_QOS_CONFIGURED_STATE(self, ase_role: str, **kwargs: Any) -> str:
        r"""
        Please configure (?P<ase_role>SINK|SOURCE) ASE to QoS Configured state.
        """

        return "OK"

    @match_description
    def MMI_BAP_CONFIGURE_ASE_TO_ENABLING_OR_STREAMING_STATE(self, state: str,
                                                             **kwargs: Any) -> str:
        r"""
        Please configure ASE to (?P<state>Enabling|Streaming) state.
        """

        return "OK"

    @match_description
    def MMI_BAP_CONFIGURE_ASE_TO_DISABLING_STATE(self, ase_role: str, **kwargs: Any) -> str:
        r"""
        Please configure (?P<ase_role>SINK|SOURCE) ASE to Disabling state.
        """

        return "OK"

    @match_description
    def MMI_BAP_CONFIGURE_ASE_TO_QOS_CONFIGURED_STATE_LC3_SETTING(self, lc3_config: str,
                                                                  ase_role: str,
                                                                  **kwargs: Any) -> str:
        r"""
        Please configure ASE state to QoS Configured with (?P<lc3_config>\d+(?:_\d+)*) in (?P<ase_role>SINK|SOURCE)
        direction.
        """

        self.log(f"ASE role: {ase_role}")
        self.le_audio.Open(connection=self.connection)
        if "SINK" in ase_role:
            self.mediaplayer.SetRepeatMode(mode=REPEAT_ALL)
            self.mediaplayer.StartTestPlayback(audio_usage=AUDIO_USAGE_MEDIA)
        elif "SOURCE" in ase_role:
            self.audio_control.SetAudioMode(audio_mode=AUDIO_MODE_IN_COMMUNICATION)
            self.audio_control.SetCommunicationDevice(connection=self.connection)
            self.audio_control.StartRecording(
                connection=self.connection,
                audio_source=AUDIO_SOURCE_VOICE_COMMUNICATION,
            )
        else:
            raise AssertionError(f"Invalid ASE role: {ase_role}.")

        return "OK"

    @match_description
    def MMI_BAP_CONFIGURE_ASE_TO_CODEC_CONFIGURED_STATE_CODEC_PARAM(self, ase_role: str,
                                                                    frequency: str,
                                                                    frame_duration: str,
                                                                    **kwargs: Any) -> str:
        r"""
        Please configure ASE state to CODEC configured with (?P<ase_role>SINK|SOURCE) ASE, Freq: (?P<frequency>\d+(?:\.\d+)?)
        KHz, Frame Duration: (?P<frame_duration>\d+(?:\.\d+)?) ms
        """

        self.log(f"ASE role: {ase_role}")
        self.le_audio.Open(connection=self.connection)
        if "SINK" in ase_role:
            self.mediaplayer.SetRepeatMode(mode=REPEAT_ALL)
            self.mediaplayer.StartTestPlayback(audio_usage=AUDIO_USAGE_MEDIA)
        elif "SOURCE" in ase_role:
            self.audio_control.SetAudioMode(audio_mode=AUDIO_MODE_IN_COMMUNICATION)
            self.audio_control.SetCommunicationDevice(connection=self.connection)
            self.audio_control.StartRecording(
                connection=self.connection,
                audio_source=AUDIO_SOURCE_VOICE_COMMUNICATION,
            )
        else:
            raise AssertionError(f"Invalid ASE role: {ase_role}.")
        return "OK"

    @match_description
    def MMI_BAP_IUT_WRITE_CONFIG_CODEC_STREAMING_STATE(self, num_ases: str, ase_role: str,
                                                       **kwargs: Any) -> str:
        r"""
        Please configure (?P<num_ases>\d) (?P<ase_role>SINK|SOURCE) ASE with Config Setting: IXIT.
        After that,
        configure to streaming state.
        """

        self.log(f"ASE role: {ase_role}")
        self.le_audio.Open(connection=self.connection)
        if "SINK" in ase_role:
            self.mediaplayer.SetRepeatMode(mode=REPEAT_ALL)
            self.mediaplayer.StartTestPlayback(audio_usage=AUDIO_USAGE_MEDIA)
        elif "SOURCE" in ase_role:
            self.audio_control.SetAudioMode(audio_mode=AUDIO_MODE_IN_COMMUNICATION)
            self.audio_control.SetCommunicationDevice(connection=self.connection)
            self.audio_control.StartRecording(
                connection=self.connection,
                audio_source=AUDIO_SOURCE_VOICE_COMMUNICATION,
            )
        else:
            raise AssertionError(f"Invalid ASE role: {ase_role}.")
        return "OK"

    @match_description
    def MMI_BAP_IUT_WRITE_CONFIG_CODEC_BIDIRECTION_STREAMING_STATE(self, test: str,
                                                                   num_sink_ases: str,
                                                                   num_source_ases: str,
                                                                   **kwargs: Any) -> str:
        r"""
        Please configure (?P<num_sink_ases>\d) SINK and (?P<num_source_ases>\d) SOURCE ASE with Config Setting: IXIT.
        After that, configure both ASEes to streaming state.
        """

        def run_bidirectional_streaming() -> None:
            self.le_audio.Open(connection=self.connection)
            if "BAP/UCL/STR/BV-543-C" in test:
                self.mediaplayer.SetRepeatMode(mode=REPEAT_ALL)
                self.mediaplayer.StartTestPlayback(
                    audio_usage=AUDIO_USAGE_NOTIFICATION_RINGTONE,
                    metadata_tag="VX_AOSP_BIDIRECTIONAL",
                )
                self.log("Waiting for the group to enter the streaming state.")
                self.le_audio.LeAudioWaitGroupStreamStatusChanged(
                    connection=self.connection, groupStreamStatus=GROUP_STREAM_STATUS_STREAMING)
                self.log("The group is in the streaming state.")

                self.audio_control.SetAudioMode(audio_mode=AUDIO_MODE_IN_COMMUNICATION)
                self.audio_control.SetCommunicationDevice(connection=self.connection)
                self.audio_control.StartRecording(
                    connection=self.connection,
                    audio_source=AUDIO_SOURCE_VOICE_COMMUNICATION,
                )
            else:
                self.audio_control.SetAudioMode(audio_mode=AUDIO_MODE_IN_COMMUNICATION)
                self.audio_control.SetCommunicationDevice(connection=self.connection)
                self.audio_control.StartRecording(
                    connection=self.connection,
                    audio_source=AUDIO_SOURCE_VOICE_COMMUNICATION,
                )
                self.mediaplayer.SetRepeatMode(mode=REPEAT_ALL)
                self.mediaplayer.StartTestPlayback(
                    audio_usage=AUDIO_USAGE_NOTIFICATION_RINGTONE,
                    metadata_tag="VX_AOSP_BIDIRECTIONAL",
                )

        threading.Thread(target=run_bidirectional_streaming, daemon=True).start()
        return "OK"

    @assert_description
    def MMI_IUT_VERIFY_AUDIO_STREAM_DATA(self, **kwargs: Any) -> str:
        """
        After processed audio stream data, please click OK.
        """

        return "OK"
