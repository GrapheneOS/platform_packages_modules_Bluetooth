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
import time

import grpc
from pandora._utils import StreamStream
from pandora.audio_control_grpc import AudioControl
from pandora.audio_control_pb2 import (
    AUDIO_MODE_IN_COMMUNICATION,
    AUDIO_MODE_NORMAL,
)
from pandora.gatt_grpc import GATT
from pandora.hfp_grpc import HFP
from pandora.host_grpc import Host
from pandora.host_pb2 import RANDOM, Connection
from pandora.le_audio_grpc import LeAudio
from pandora.le_audio_pb2 import (
    AUDIO_SOURCE_VOICE_COMMUNICATION,
    AUDIO_USAGE_MEDIA,
    AUDIO_USAGE_VOICE_COMMUNICATION,
    GROUP_STREAM_STATUS_STREAMING,
)
from pandora.mediaplayer_grpc import MediaPlayer
from pandora.mediaplayer_pb2 import REPEAT_ALL
from pandora.security_grpc import Security, SecurityStorage
from pandora.security_pb2 import LE_LEVEL3, PairingEvent, PairingEventAnswer
from pandora.telecom_grpc import Telecom
from pandora.telecom_pb2 import (
    CALL_STATE_RINGING,
    DIRECTION_INCOMING,
)
from pandora.vcp_grpc import VCP
from pandora.vcp_pb2 import CONNECTION_POLICY_ALLOWED, CONNECTION_POLICY_FORBIDDEN

from mmi2grpc._helpers import assert_description, match_description
from mmi2grpc._proxy import ProfileProxy
from mmi2grpc._rootcanal import Dongle, RootCanal

IXIT_PHONE_NUMBER = 1234567890


class TMAPProxy(ProfileProxy):

    def __init__(self, channel: grpc.Channel, rootcanal: RootCanal) -> None:
        super().__init__(channel)
        self.security_storage: SecurityStorage = SecurityStorage(channel)
        self.rootcanal: RootCanal = rootcanal
        self.gatt: GATT = GATT(channel)
        self.host: Host = Host(channel)
        self.le_audio: LeAudio = LeAudio(channel)
        self.audio_control: AudioControl = AudioControl(channel)
        self.hfp: HFP = HFP(channel)
        self.vcp: VCP = VCP(channel)
        self.mediaplayer: MediaPlayer = MediaPlayer(channel)
        self.security: Security = Security(channel)
        self.pairing_events: StreamStream[PairingEventAnswer,
                                          PairingEvent] = self.security.OnPairing()
        self.connection: Connection | None = None
        self.telecom: Telecom = Telecom(channel)

    def test_started(self, test: str, **kwargs) -> str:
        self.rootcanal.select_pts_dongle(Dongle.LAIRD_BL654)
        return "OK"

    def __del__(self) -> None:
        if self.connection is not None:
            with contextlib.suppress(Exception):
                self.host.Disconnect(connection=self.connection)
            self.connection = None
        with contextlib.suppress(Exception):
            self.hfp.DeclineCall()
        with contextlib.suppress(Exception):
            self.mediaplayer.StopTestPlayback()
        with contextlib.suppress(Exception):
            self.audio_control.StopRecording()
        with contextlib.suppress(Exception):
            self.audio_control.ClearCommunicationDevice()
        with contextlib.suppress(Exception):
            self.audio_control.SetAudioMode(audio_mode=AUDIO_MODE_NORMAL)

    @assert_description
    def _mmi_20100(self, test: str, pts_addr: bytes, **kwargs) -> str:
        """
        Please initiate a GATT connection to the PTS.

        Description: Verify that
        the Implementation Under Test (IUT) can initiate a GATT connect request
        to the PTS.
        """

        self.security_storage.DeleteBond(public=pts_addr)
        if self.connection is not None:
            with contextlib.suppress(Exception):
                self.host.Disconnect(connection=self.connection)
            self.connection = None
        self.connection = self.host.ConnectLE(own_address_type=RANDOM, public=pts_addr).connection
        assert self.connection is not None

        def secure() -> None:
            assert self.connection is not None
            self.security.Secure(connection=self.connection, le=LE_LEVEL3)

        threading.Thread(target=secure, daemon=True).start()

        # It may happen that VCP write triggered by Audio Framework happens too early,
        # when the service is not yet ready on the remote side. We will enable VCP
        # later in the MMI that requires it.
        self.vcp.SetConnectionPolicy(connection=self.connection, policy=CONNECTION_POLICY_FORBIDDEN)

        return "OK"

    @match_description
    def _mmi_2004(self, pts_addr: bytes, passkey: str, **kwargs) -> str:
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

        raise AssertionError(f"Passkey {passkey} not matched with any pairing event for"
                             f" {pts_addr.hex()}.")

    @match_description
    def _mmi_20106(self, test: str, characteristic_name: str, type: str, **kwargs) -> str:
        """
        Please write to Client Characteristic Configuration Descriptor
        of (?P<characteristic_name>(ASE Control Point))
        characteristic to enable (?P<type>(notification|indication)).
        """

        return "OK"

    @assert_description
    def MMI_TMAP_CONFIGURE_TO_STREAMING(self, test: str, **kwargs) -> str:
        """
        Please configure to Streaming state by starting the CAP Unicast Audio
        Start Procedure. In order to start the CAP Unicast Audio Start
        Procedure, the IUT may simulate/receive an incoming call, accepts and
        establishes the call with confirmation from the Upper Tester.
        """

        assert self.connection is not None

        def start_streaming() -> None:
            self.le_audio.Open(connection=self.connection)
            self.audio_control.SetAudioMode(audio_mode=AUDIO_MODE_IN_COMMUNICATION)
            self.audio_control.SetCommunicationDevice(connection=self.connection)
            self.audio_control.StartRecording(
                connection=self.connection,
                audio_source=AUDIO_SOURCE_VOICE_COMMUNICATION,
            )
            self.mediaplayer.SetRepeatMode(mode=REPEAT_ALL)
            self.mediaplayer.StartTestPlayback(
                audio_usage=AUDIO_USAGE_VOICE_COMMUNICATION,
                metadata_tag="VX_AOSP_BIDIRECTIONAL",
            )
            with contextlib.suppress(grpc.RpcError):
                self.le_audio.LeAudioWaitGroupStreamStatusChanged(
                    connection=self.connection,
                    groupStreamStatus=GROUP_STREAM_STATUS_STREAMING,
                )
                time.sleep(1)
                self.telecom.CreateConnection(
                    number=str(IXIT_PHONE_NUMBER),
                    direction=DIRECTION_INCOMING,
                )

        threading.Thread(target=start_streaming, daemon=True).start()

        return "OK"

    @assert_description
    def MMI_TMAP_START_CCP_DISCOVERY(self, **kwargs) -> str:
        """
        Please click ok when the tester is ready to discover Generic Telephone
        Bearer Service
        """

        return "OK"

    @assert_description
    def MMI_TMAP_ORDER_IUT_START_INCOMING_CALL(self, **kwargs) -> str:
        """
        Please order IUT to receive an incoming call, accepts and establishes
        the call with confirmation from the Upper Tester
        """

        try:
            self.telecom.WaitCallState(state=CALL_STATE_RINGING, timeout=5)
        except Exception:

            def enable_call() -> None:
                self.telecom.CreateConnection(number=str(IXIT_PHONE_NUMBER),
                                              direction=DIRECTION_INCOMING)

            threading.Thread(target=enable_call, daemon=True).start()
            self.telecom.WaitCallState(state=CALL_STATE_RINGING)

        time.sleep(2)
        self.telecom.AnswerCall()
        return "OK"

    @assert_description
    def MMI_TMAP_IUT_START_CAP_UNICAST_AUDIO_START_PROCEDURE_UMS(self, **kwargs) -> str:
        """
        Please click Ok when IUT is ready to start the CAP Unicast Audio Start
        Procedure.
        """

        assert self.connection is not None
        self.le_audio.Open(connection=self.connection)
        self.mediaplayer.SetRepeatMode(mode=REPEAT_ALL)
        self.mediaplayer.StartTestPlayback(audio_usage=AUDIO_USAGE_MEDIA)
        return "OK"

    @match_description
    def MMI_BAP_IUT_WRITE_CONFIG_CODEC_STREAMING_STATE(self, ase_count: str, ase_direction: str,
                                                       config_setting: str, **kwargs) -> str:
        r"""
        Please configure (?P<ase_count>\d+) (?P<ase_direction>SINK|SOURCE)
        ASE with Config Setting: (?P<config_setting>[\w_]+).
        After that, configure to streaming state.
        """

        assert self.connection is not None
        self.le_audio.Open(connection=self.connection)
        self.mediaplayer.SetRepeatMode(mode=REPEAT_ALL)
        self.mediaplayer.StartTestPlayback(audio_usage=AUDIO_USAGE_MEDIA)
        return "OK"

    @assert_description
    def MMI_IUT_VERIFY_AUDIO_STREAM_DATA(self, **kwargs) -> str:
        """
        After processed audio stream data, please click OK.
        """
        return "OK"

    @match_description
    def _mmi_20107(self, test: str, characteristic_name: str, handle: str, **kwargs) -> str:
        r"""
        Please send Read Request to read (?P<characteristic_name>.*) characteristic
        with handle = (?P<handle>\S*).
        """

        # Enable VCP, so that the notifications are sent from the remote.
        assert self.connection is not None
        self.vcp.SetConnectionPolicy(connection=self.connection, policy=CONNECTION_POLICY_ALLOWED)
        self.vcp.WaitConnect(connection=self.connection)

        handle_int = int(handle, base=16)
        self.gatt.ReadCharacteristicFromHandle(
            connection=self.connection,
            handle=handle_int,
        )

        return "OK"

    def _terminate_call(self) -> None:
        with contextlib.suppress(Exception):
            self.telecom.DeclineCall()
            self.mediaplayer.StopTestPlayback()
            self.audio_control.StopRecording()
            self.audio_control.ClearCommunicationDevice()
            self.audio_control.SetAudioMode(audio_mode=AUDIO_MODE_NORMAL)

    @match_description
    def _mmi_20110(self, test: str, volume_setting: str, **kwargs) -> str:
        r"""
        Please send write request to handle 0x[0-9A-Fa-f]{4} with following value.
        Volume Control Point:
            Op Code: \[4 \(0x04\)]\ Set Absolute Volume
            Change
            Counter: <WildCard: Exists>
            Volume Setting: \[(?P<volume_setting>\d+) \(0x[0-9a-fA-F]+\)\].*
        """
        assert self.connection is not None
        self.vcp.SetConnectionPolicy(connection=self.connection, policy=CONNECTION_POLICY_ALLOWED)
        self.vcp.WaitConnect(connection=self.connection)
        volume_value = int(volume_setting)
        self.log(f"Set device volume={volume_value}")
        self.vcp.SetDeviceVolume(connection=self.connection, volume=volume_value)
        time.sleep(2)

        if "BV-01-C" in test or volume_value == 0:
            timer = threading.Timer(interval=3.0, function=self._terminate_call)
            timer.daemon = True
            timer.start()

        return "OK"

    @assert_description
    def MMI_TMAP_SEND_ORIGINATE_CALL(self, **kwargs) -> str:
        """
        Click OK will send CCP Originate Call.
        """
        return "OK"

    @assert_description
    def MMI_TMAP_ORDER_IUT_TERMINATE_CALL(self, **kwargs) -> str:
        """
        Please order IUT to hang up the call
        """
        self._terminate_call()
        return "OK"
