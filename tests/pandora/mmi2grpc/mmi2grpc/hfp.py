# Copyright (C) 2024 The Android Open Source Project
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
"""HFP proxy module."""
import sys
import threading
import time
from typing import Any

import grpc
from pandora._utils import StreamStream
from pandora.hfp_grpc import HFP
from pandora.host_grpc import Host
from pandora.host_pb2 import CONNECTABLE, DISCOVERABLE_GENERAL, Connection
from pandora.security_grpc import Security, SecurityStorage
from pandora.security_pb2 import PairingEvent, PairingEventAnswer
from pandora.hfp_pb2 import SCO_AUDIO_STATE_CONNECTED
from pandora.telecom_grpc import Telecom
from pandora.telecom_pb2 import (
    AUDIO_PATH_HANDSFREE,
    AUDIO_PATH_SPEAKERS,
    CALL_STATE_ACTIVE,
    CALL_STATE_RINGING,
    DIRECTION_INCOMING,
)

from mmi2grpc._helpers import assert_description, match_description, run_in_background
from mmi2grpc._proxy import ProfileProxy
from mmi2grpc._rootcanal import RootCanal

# Standard time to wait before asking for waitConnection
WAIT_DELAY_BEFORE_CONNECTION = 2

IXIT_PHONE_NUMBER = 42
IXIT_SECOND_PHONE_NUMBER = 43


class HFPProxy(ProfileProxy):

    def __init__(self, test: str, channel: grpc.Channel, rootcanal: RootCanal) -> None:
        super().__init__(channel)
        self.hfp: HFP = HFP(channel)
        self.host: Host = Host(channel)
        self.security: Security = Security(channel)
        self.security_storage: SecurityStorage = SecurityStorage(channel)
        self.rootcanal: RootCanal = rootcanal
        self.telecom: Telecom = Telecom(channel)
        self.connection: Connection | None = None

        self._auto_confirm_requests()

    def _ensure_connection(self, pts_addr: bytes | None = None) -> Connection:
        if self.connection:
            return self.connection
        if pts_addr is not None:
            self.connection = self.host.Connect(address=pts_addr).connection
            return self.connection
        raise RuntimeError("Cannot connect to PTS without address")

    def asyncWaitConnection(self,
                            pts_addr: bytes,
                            delay: int | float = WAIT_DELAY_BEFORE_CONNECTION) -> None:
        """
        Send a WaitConnection in a grpc callback
        """

        def waitConnectionCallback(proxy: "HFPProxy", pts_addr: bytes) -> None:
            proxy.connection = proxy.host.WaitConnection(address=pts_addr).connection

        print("HFP placeholder mmi: asyncWaitConnection", file=sys.stderr)
        th = threading.Timer(interval=delay, function=waitConnectionCallback, args=(self, pts_addr))
        th.daemon = True
        th.start()

    def test_started(self, test: str, pts_addr: bytes, **kwargs: Any) -> str:
        self.telecom.DeclineCall()
        if test not in ("HFP/AG/SLC/BV-02-C", "HFP/AG/SLC/BV-04-C"):
            self.asyncWaitConnection(pts_addr)

        return "OK"

    @assert_description
    def TSC_delete_pairing_iut(self, pts_addr: bytes, **kwargs: Any) -> str:
        """
        Delete the pairing with the PTS using the Implementation Under Test
        (IUT), then click Ok.
        """

        self.security_storage.DeleteBond(public=pts_addr)
        return "OK"

    @assert_description
    @run_in_background
    def TSC_iut_enable_slc(self, test: str, pts_addr: bytes, **kwargs: Any) -> None:
        """
        Click Ok, then initiate a service level connection from the
        Implementation Under Test (IUT) to the PTS.
        """
        connection = self._ensure_connection(pts_addr)
        if "HFP/HF" in test:
            self.hfp.EnableSlcAsHandsfree(connection=connection)
        else:
            self.hfp.EnableSlc(connection=connection)

    @assert_description
    def TSC_iut_search(self, **kwargs: Any) -> str:
        """
        Using the Implementation Under Test (IUT), perform a search for the PTS.
        If found, click OK.
        """

        return "OK"

    @assert_description
    @run_in_background
    def TSC_iut_connect(self, pts_addr: bytes, test: str = "", **kwargs: Any) -> None:
        """
        Click Ok, then make a connection request to the PTS from the
        Implementation Under Test (IUT).
        """
        connection = self._ensure_connection(pts_addr)
        if "HFP/HF" in test:
            self.hfp.EnableSlcAsHandsfree(connection=connection)
        else:
            self.hfp.EnableSlc(connection=connection)

    @assert_description
    def TSC_iut_connectable(self, pts_addr: bytes, test: str, **kwargs: Any) -> str:
        """
        Make the Implementation Under Test (IUT) connectable, then click Ok.
        """

        self.host.SetConnectabilityMode(mode=CONNECTABLE)
        # these two test cases fail if Connection is established in "TSC_iut_enable_slc"
        if test in ("HFP/AG/SLC/BV-02-C", "HFP/AG/SLC/BV-04-C"):
            self._ensure_connection(pts_addr)

        return "OK"

    @assert_description
    @run_in_background
    def TSC_iut_disable_slc(self, test: str, pts_addr: bytes, **kwargs: Any) -> None:
        """
        Click Ok, then disable the service level connection using the
        Implementation Under Test (IUT).
        """
        connection = self._ensure_connection(pts_addr)
        if "HFP/HF" in test:
            self.hfp.DisableSlcAsHandsfree(connection=connection)
        else:
            self.hfp.DisableSlc(connection=connection)

    @assert_description
    def TSC_make_battery_charged(self, pts_addr: bytes | None = None, **kwargs: Any) -> str:
        """
        Click Ok, then manipulate the Implementation Under Test (IUT) so that
        the battery is fully charged.
        """

        connection = self._ensure_connection(pts_addr)
        self.hfp.SetBatteryLevel(connection=connection, battery_percentage=100)

        return "OK"

    @assert_description
    def TSC_make_battery_discharged(self, pts_addr: bytes | None = None, **kwargs: Any) -> str:
        """
        Manipulate the Implementation Under Test (IUT) so that the battery level
        is not fully charged, then click Ok.
        """

        connection = self._ensure_connection(pts_addr)
        self.hfp.SetBatteryLevel(connection=connection, battery_percentage=42)

        return "OK"

    @assert_description
    @run_in_background
    def TSC_ag_iut_enable_call(self, **kwargs: Any) -> None:
        """
        Click Ok, then place a call from an external line to the Implementation
        Under Test (IUT). Do not answer the call unless prompted to do so.
        """
        self.telecom.CreateConnection(number=str(IXIT_PHONE_NUMBER), direction=DIRECTION_INCOMING)

    @assert_description
    def TSC_verify_audio(self, test: str, **kwargs: Any) -> str:
        """
        Verify the presence of an audio connection, then click Ok.
        """
        try:
            self.telecom.SetAudioPath(audio_path=AUDIO_PATH_HANDSFREE)
            self.hfp.WaitScoAudioState(state=SCO_AUDIO_STATE_CONNECTED)
        except Exception as e:
            self.log(f"SetAudioPath failed: {e}")

        return "OK"

    @assert_description
    @run_in_background
    def TSC_ag_iut_disable_call_external(self, **kwargs: Any) -> None:
        """
        Click Ok, then end the call using the external terminal.
        """
        self.telecom.DeclineCall()

    @assert_description
    @run_in_background
    def TSC_iut_enable_audio_using_codec(self, **kwargs: Any) -> None:
        """
        Click OK, then initiate an audio connection using the Codec Connection
        Setup procedure.
        """
        self.telecom.SetAudioPath(audio_path=AUDIO_PATH_HANDSFREE)

    @assert_description
    @run_in_background
    def TSC_iut_enable_audio_using_codec_WBS(self, **kwargs: Any) -> None:
        """
        Click OK, then initiate an audio connection with WBS codec using the
        Codec Connection Setup procedure.
        """
        self.telecom.SetAudioPath(audio_path=AUDIO_PATH_HANDSFREE)

    @assert_description
    @run_in_background
    def TSC_iut_disable_audio(self, test: str, pts_addr: bytes, **kwargs: Any) -> None:
        """
        Click Ok, then close the audio connection (SCO) between the
        Implementation Under Test (IUT) and the PTS.  Do not close the serivice
        level connection (SLC) or power-off the IUT.
        """
        if "HFP/HF" in test:
            connection = self._ensure_connection(pts_addr)
            self.hfp.DisconnectToAudioAsHandsfree(connection=connection)
        else:
            self.telecom.SetAudioPath(audio_path=AUDIO_PATH_SPEAKERS)

    @assert_description
    def TSC_verify_no_audio(self, **kwargs: Any) -> str:
        """
        Verify the absence of an audio connection (SCO), then click Ok.
        """

        return "OK"

    @assert_description
    @run_in_background
    def TSC_iut_enable_audio(self, test: str, pts_addr: bytes, **kwargs: Any) -> None:
        """
        Click Ok, then initiate an audio connection (SCO) from the
        Implementation Under Test (IUT) to the PTS.
        """
        if "HFP/HF" in test:
            connection = self._ensure_connection(pts_addr)
            self.hfp.ConnectToAudioAsHandsfree(connection=connection)
        else:
            self.telecom.SetAudioPath(audio_path=AUDIO_PATH_HANDSFREE)

    @assert_description
    @run_in_background
    def TSC_iut_disable_audio_slc_down_ok(self, pts_addr: bytes, **kwargs: Any) -> None:
        """
        Click OK, then close the audio connection (SCO) between the
        Implementation Under Test (IUT) and the PTS.  If necessary, it is OK to
        close the service level connection. Do not power-off the IUT.
        """
        connection = self._ensure_connection(pts_addr)
        self.hfp.DisableSlc(connection=connection)

    @assert_description
    def TSC_ag_iut_call_no_slc(self, **kwargs: Any) -> str:
        """
        Place a call from an external line to the Implementation Under Test
        (IUT).  When the call is active, click Ok.
        """

        self.telecom.CreateConnection(number=str(IXIT_PHONE_NUMBER), direction=DIRECTION_INCOMING)
        self.telecom.WaitCallState(state=CALL_STATE_RINGING)
        self.telecom.AnswerCall()
        self.telecom.WaitCallState(state=CALL_STATE_ACTIVE)

        return "OK"

    @assert_description
    @run_in_background
    def TSC_ag_iut_enable_second_call(self, **kwargs: Any) -> None:
        """
        Click Ok, then place a second call from an external line to the
        Implementation Under Test (IUT). Do not answer the call unless prompted
        to do so.
        """
        self.telecom.CreateConnection(number=str(IXIT_SECOND_PHONE_NUMBER),
                                      direction=DIRECTION_INCOMING)

    @assert_description
    @run_in_background
    def TSC_ag_iut_call_swap(self, **kwargs: Any) -> None:
        """
        Click Ok, then place the current call on hold and make the incoming/held
        call active using the Implementation Under Test (IUT).
        """
        self.telecom.SwapActiveCall()

    @assert_description
    def TSC_verify_audio_second_call(self, **kwargs: Any) -> str:
        """
        Verify the audio is returned to the 2nd call and then click Ok.  Resume
        action may be needed.  If the audio is not returned to the 2nd call,
        click Cancel.
        """
        try:
            self.telecom.SetAudioPath(audio_path=AUDIO_PATH_HANDSFREE)
            self.hfp.WaitScoAudioState(state=SCO_AUDIO_STATE_CONNECTED)
        except Exception as e:
            self.log(f"SetAudioPath failed: {e}")

        return "OK"

    @assert_description
    def TSC_ag_iut_disable_call_after_verdict(self, **kwargs: Any) -> str:
        """
        After the test verdict  is given, end all active calls using the
        external line or the Implementation Under Test (IUT).  Click OK to
        continue.
        """

        self.telecom.DeclineCall()

        return "OK"

    @assert_description
    def TSC_disable_ag_cellular_network_expect_no_notification(self, **kwargs: Any) -> str:
        """
        Disable the control channel, such that the AG is de-registered. Then,
        click OK.
        """

        return "OK"

    @assert_description
    def TSC_verify_no_ecnr(self, **kwargs: Any) -> str:
        """
        Verify that EC and NR functionality is disabled, then click Ok.
        """

        return "OK"

    @assert_description
    def TSC_disable_inband_ring(self, **kwargs: Any) -> str:
        """
        Click Ok, then disable the in-band ringtone using the Implemenation
        Under Test (IUT).
        """

        self.hfp.SetInBandRingtone(enabled=False)
        self.host.Reset()

        return "OK"

    @assert_description
    def TSC_wait_until_ringing(self, **kwargs: Any) -> str:
        """
        When the Implementation Under Test (IUT) alerts the incoming call, click
        Ok.
        """

        # we are triggering a call from modem_simulator, so the alert is immediate

        return "OK"

    @assert_description
    def TSC_verify_incoming_call_ag(self, **kwargs: Any) -> str:
        """
        Verify that there is an incoming call on the Implementation Under Test
        (IUT).
        """

        # we are triggering a call from modem_simulator, so this is guaranteed

        return "OK"

    @assert_description
    @run_in_background
    def TSC_disable_ag_cellular_network_expect_notification(self, pts_addr: bytes,
                                                            **kwargs: Any) -> None:
        """
        Click OK. Then, disable the control channel, such that the AG is de-
        registered.
        """
        connection = self._ensure_connection(pts_addr)
        self.hfp.DisableSlc(connection=connection)

    @assert_description
    def TSC_adjust_ag_battery_level_expect_no_notification(self,
                                                           pts_addr: bytes | None = None,
                                                           **kwargs: Any) -> str:
        """
        Adjust the battery level on the AG to a level that should cause a
        battery level indication to be sent to HF. Then, click OK.
        """

        connection = self._ensure_connection(pts_addr)
        self.hfp.SetBatteryLevel(connection=connection, battery_percentage=42)

        return "OK"

    def TSC_verify_subscriber_number(self, **kwargs: Any) -> str:
        """
        Using the Implementation Under Test (IUT), verify that the following is
        a valid Audio Gateway (AG) subscriber number, then click
        Ok."+15551234567"nnNOTE: Subscriber service type is 145
        """

        return "OK"

    def TSC_ag_prepare_at_bldn(self, **kwargs: Any) -> str:
        r"""
        Place the Implemenation Under Test (IUT) in a state which will accept an
        outgoing call set-up request from the PTS, then click OK.

        Note:  The
        PTS will send a request to establish an outgoing call from the IUT to
        the last dialed number.  Answer the incoming call when alerted.
        """

        self.telecom.MakeCall(number=str(IXIT_PHONE_NUMBER))
        self.telecom.WaitCallState(state=CALL_STATE_RINGING)
        self.telecom.DeclineCall()
        self.telecom.WaitCallState(state=CALL_STATE_ACTIVE)

        return "OK"

    @assert_description
    def TSC_ag_iut_prepare_for_atd(self, **kwargs: Any) -> str:
        """
        Place the Implementation Under Test (IUT) in a mode that will allow an
        outgoing call initiated by the PTS, and click Ok.
        """

        return "OK"

    @assert_description
    @run_in_background
    def TSC_terminal_answer_call(self, **kwargs: Any) -> None:
        """
        Click Ok, then answer the incoming call on the external terminal.
        """
        self.log("Answering")
        self.telecom.AnswerConnection(number=str(IXIT_PHONE_NUMBER))

    @match_description
    def TSC_signal_strength_verify(self, **kwargs: Any) -> str:
        r"""
        Verify that the signal reported on the Implementaion Under Test \(IUT\) is
        proportional to the value \(out of 5\), then click Ok.[0-9]
        """

        return "OK"

    @assert_description
    def TSC_signal_strength_impair(self, **kwargs: Any) -> str:
        """
        Impair the cellular signal by placing the Implementation Under Test
        (IUT) under partial RF shielding, then click Ok.
        """

        return "OK"

    @assert_description
    def TSC_verify_network_operator(self, **kwargs: Any) -> str:
        """
        Verify the following information matches the network operator reported
        on the Implementation Under Test (IUT), then click Ok:"Android Virtual "
        """

        return "OK"

    @assert_description
    def TSC_INFO_slc_with_30_seconds_wait(self, **kwargs: Any) -> str:
        """
        After clicking the OK button, PTS will connect to the IUT and then be
        idle for 30 seconds as part of the test procedure.

        Click OK to proceed.
        """

        return "OK"

    @assert_description
    @run_in_background
    def TSC_ag_iut_disable_call(self, **kwargs: Any) -> None:
        """
        Click Ok, then end the call using the Implemention Under Test IUT).
        """
        self.telecom.DeclineCall()

    @match_description
    def TSC_dtmf_verify(self, **kwargs: Any) -> str:
        """
        Verify the DTMF code, then click Ok. .
        """

        return "OK"

    @assert_description
    def TSC_TWC_instructions(self, **kwargs: Any) -> str:
        """
        NOTE: The following rules apply for this test case:

        1.
        TSPX_phone_number - the 1st call
        2. TSPX_second_phone_number - the 2nd
        call

        Edits can be made within the IXIT settings for the above phone
        numbers.
        """

        return "OK"

    def TSC_call_swap_and_disable_held_tester(self, **kwargs: Any) -> str:
        """
        Set the Implementation Under Test (IUT) in a state that will allow the
        PTS to initiate a AT+CHLD=1 operation,  then click Ok.

        Note: Upon
        receiving the said command, the IUT will simultaneously drop the active
        call and make the held call active.
        """
        return "OK"

    @assert_description
    def TSC_verify_audio_first_call(self, **kwargs: Any) -> str:
        """
        Verify the audio is returned to the 1st call and click Ok. Resume action
        my be needed.  If the audio is not present in the 1st call, click
        Cancel.
        """
        try:
            self.telecom.SetAudioPath(audio_path=AUDIO_PATH_HANDSFREE)
            self.hfp.WaitScoAudioState(state=SCO_AUDIO_STATE_CONNECTED)
        except Exception as e:
            self.log(f"SetAudioPath failed: {e}")

        return "OK"

    @assert_description
    def TSC_ag_iut_dial_out_second(self, **kwargs: Any) -> str:
        """
        Verify that the last number dialed on the Implementation Under Test
        (IUT) matches the TSPX_Second_phone_number entered in the IXIT settings.
        """

        # TODO

        return "OK"

    @assert_description
    def TSC_prepare_iut_for_vra(self, pts_addr: bytes, test: str, **kwargs: Any) -> str:
        """
        Place the Implementation Under Test (IUT) in a state which will allow a
        request from the PTS to activate voice recognition, then click Ok.
        """

        if "HFP/HF" not in test:
            connection = self._ensure_connection(pts_addr)
            self.hfp.SetVoiceRecognition(
                enabled=True,
                connection=connection,
            )

        return "OK"

    @assert_description
    def TSC_prepare_iut_for_vrd(self, **kwargs: Any) -> str:
        """
        Place the Implementation Under Test (IUT) in a state which will allow a
        voice recognition deactivation from PTS, then click Ok.
        """

        return "OK"

    @assert_description
    def TSC_ag_iut_clear_call_history(self, **kwargs: Any) -> str:
        """
        Clear the call history on  the Implementation Under Test (IUT) such that
        there are zero records of any numbers dialed, then click Ok.
        """

        self.telecom.ClearCallHistory()

        return "OK"

    @assert_description
    @run_in_background
    def TSC_reject_call(self, test: str, pts_addr: bytes, **kwargs: Any) -> None:
        """
        Click Ok, then reject the incoming call using the Implemention Under
        Test (IUT).
        """
        if "HFP/HF" in test:
            connection = self._ensure_connection(pts_addr)
            self.hfp.DeclineCallAsHandsfree(connection=connection)
        else:
            self.telecom.DeclineCall()

    @assert_description
    @run_in_background
    def TSC_hf_iut_answer_call(self, pts_addr: bytes, **kwargs: Any) -> None:
        """
        Click Ok, then answer the incoming call using the Implementation Under
        Test (IUT).
        """
        connection = self._ensure_connection(pts_addr)
        self.hfp.AnswerCallAsHandsfree(connection=connection)

    @assert_description
    def TSC_iut_disable_audio_poweroff_ok(self, **kwargs: Any) -> str:
        """
        Click Ok, then close the audio connection (SCO) by one of the following
        ways:

        1. Close the service level connection (SLC)
        2. Powering off the
        Implementation Under Test (IUT)
        """

        self.host.Reset()

        return "OK"

    @assert_description
    def TSC_verify_inband_ring(self, **kwargs: Any) -> str:
        """
        Verify that the in-band ringtone is audible, then click Ok.
        """

        return "OK"

    @assert_description
    def TSC_verify_inband_ring_muting(self, **kwargs: Any) -> str:
        """
        Verify that the in-band ringtone is not audible , then click Ok.
        """

        return "OK"

    @assert_description
    @run_in_background
    def TSC_hf_iut_disable_call(self, pts_addr: bytes, **kwargs: Any) -> None:
        """
        Click Ok, then end the call process from the Implementation Under Test
        (IUT).
        """
        assert self.connection is not None
        self.hfp.EndCallAsHandsfree(connection=self.connection)

    @assert_description
    def TSC_mute_inband_ring_iut(self, **kwargs: Any) -> str:
        """
        Mute the in-band ringtone on the Implementation Under Test (IUT) and
        then click OK.
        """

        return "OK"

    @assert_description
    def TSC_verify_iut_alerting(self, **kwargs: Any) -> str:
        """
        Verify that the Implementation Under Test (IUT) is generating a local
        alert, then click Ok.
        """

        return "OK"

    @assert_description
    def TSC_verify_iut_not_alerting(self, **kwargs: Any) -> str:
        """
        Verify that the Implementation Under Test (IUT) is not generating a
        local alert.
        """

        return "OK"

    @assert_description
    @run_in_background
    def TSC_hf_iut_enable_call_number(self, pts_addr: bytes, **kwargs: Any) -> None:
        """
        Click Ok, then place an outgoing call from the Implementation Under Test
        (IUT) using an enterted phone number.
        """
        assert self.connection is not None
        self.hfp.MakeCallAsHandsfree(connection=self.connection, number="42")

    @assert_description
    @run_in_background
    def TSC_hf_iut_enable_call_memory(self, **kwargs: Any) -> None:
        """
        Click Ok, then place an outgoing call from the Implementation Under Test
        (IUT) by entering the memory index.  For further clarification please
        see the HFP 1.5 Specification.
        """
        assert self.connection is not None
        self.hfp.MakeCallAsHandsfree(connection=self.connection, number=">1")

    @assert_description
    @run_in_background
    def TSC_hf_iut_call_swap_then_disable_held_alternative(self, pts_addr: bytes,
                                                           **kwargs: Any) -> None:
        """
        Using the Implementation Under Test (IUT), perform one of the following
        two actions:

        1. Click OK, make the held/waiting call active, disabling
        the active call.
        2. Click OK, make the held/waiting call active, placing
        the active call on hold.
        """
        assert self.connection is not None
        self.hfp.CallTransferAsHandsfree(connection=self.connection)

    @assert_description
    def TSC_iut_make_discoverable(self, **kwargs: Any) -> str:
        """
        Place the Implementation Under Test (IUT) in discoverable mode, then
        click Ok.
        """

        self.host.SetDiscoverabilityMode(mode=DISCOVERABLE_GENERAL)

        return "OK"

    @assert_description
    def TSC_iut_accept_connection(self, **kwargs: Any) -> str:
        """
        Click Ok, then accept the pairing and connection requests on the
        Implementation Under Test (IUT), if prompted.
        """

        return "OK"

    @assert_description
    def TSC_voice_recognition_enable_iut(self, pts_addr: bytes, **kwargs: Any) -> str:
        """
        Using the Implementation Under Test (IUT), activate voice recognition.
        """

        assert self.connection is not None
        self.hfp.SetVoiceRecognitionAsHandsfree(
            enabled=True,
            connection=self.connection,
        )

        return "OK"

    @assert_description
    def TSC_voice_recognition_disable_iut(self, pts_addr: bytes, **kwargs: Any) -> str:
        """
        Using the Implementation Under Test (IUT), deactivate voice recognition.
        """

        assert self.connection is not None
        self.hfp.SetVoiceRecognitionAsHandsfree(
            enabled=False,
            connection=self.connection,
        )

        return "OK"

    @match_description
    def TSC_dtmf_send(self, pts_addr: bytes, dtmf: str, **kwargs: Any) -> str:
        r"""
        Send the DTMF code, then click Ok. (?P<dtmf>.*)
        """

        assert self.connection is not None
        self.hfp.SendDtmfFromHandsfree(
            connection=self.connection,
            code=dtmf[0].encode("ascii")[0],
        )

        return "OK"

    @assert_description
    def TSC_verify_hf_iut_reports_held_and_active_call(self, **kwargs: Any) -> str:
        """
        Verify that the Implementation Under Test (IUT) interprets both held and
        active call signals, then click Ok.  If applicable, verify that the
        information is correctly displayed on the IUT, then click Ok.
        """

        return "OK"

    @run_in_background
    def TSC_rf_shield_iut_or_pts(self, **kwargs: Any) -> None:
        """
        Click Ok, then move the PTS and the Implementation Under Test (IUT) out
        of range of each other by performing one of the following IUT specific
        actions:

        1. Hands Free (HF) IUT - Place the IUT in the RF shield box or
        physically take out of range from the PTS.

        2. Audio Gateway (AG) IUT-
        Physically take the IUT out range.  Do not place in the RF shield box as
        it will interfere with the cellular network.

        Note: The PTS can also be
        placed in the RF shield box if necessary.
        """
        self.rootcanal.move_out_of_range()

    @assert_description
    @run_in_background
    def TSC_rf_shield_open(self, **kwargs: Any) -> None:
        """
        Click Ok, then remove the Implementation Under Test (IUT) and/or the PTS
        from the RF shield.  If the out of range method was used, bring the IUT
        and PTS back within range.
        """
        self.rootcanal.move_in_range()

    @match_description
    def TSC_verify_speaker_volume(self, volume: str, **kwargs: Any) -> str:
        r"""
        Verify that the Hands Free \(HF\) speaker volume is displayed correctly on
        the Implementation Under Test \(IUT\).(?P<volume>[0-9]*)
        """

        return "OK"

    @assert_description
    def TSC_ag_iut_clear_memory(self, **kwargs: Any) -> str:
        """
        Clear the memory indexed by TSPX_phone_number_memory on the AG such that
        the memory slot becomes empty, then Click OK.
        """
        self.telecom.ClearCallHistory()

        return "OK"

    @assert_description
    def TSC_enable_call_memory_invalid_tester(self, **kwargs: Any) -> str:
        """
        The PTS will send a call request containing an invalid/out of range
        memory index from the TSPX_phone_number_memory_invalid_index found in
        the IXIT settings.
        """

        return "OK"

    @assert_description
    @run_in_background
    def TSC_hf_iut_enable_call_memory_invalid(self, pts_addr: bytes, **kwargs: Any) -> None:
        """
        Click Ok, then attempt to place an outgoing call from the Implementation
        Under Test (IUT) by entering a memory index which does not equal the
        TSPX_phone_number_memory.  For further clarification please see the HFP
        1.5 Specification.
        """
        assert self.connection is not None
        self.hfp.MakeCallAsHandsfree(connection=self.connection, number=">9999")

    @assert_description
    def TSC_hf_iut_verify_call_disable(self, **kwargs: Any) -> str:
        """
        Verify that the call is disabled on the Implementation Under Test (IUT)
        and then click Ok.
        """

        return "OK"

    @assert_description
    def TSC_verify_subscriber_number_unsupported(self, **kwargs: Any) -> str:
        """
        Using the Implementation Under Test (IUT), verify that the subscriber
        number information is not supported by the PTS, then click Ok.
        """

        return "OK"

    @assert_description
    def TSC_query_call_list(self, **kwargs: Any) -> str:
        """
        Using the Implementation Under Test (IUT), query the list of currents
        calls on the Audio Gateway (AG), then click Ok.
        """

        return "OK"

    @assert_description
    def TSC_verify_clcc_receipt(self, **kwargs: Any) -> str:
        """
        Verify that the +CLCC response(s) received by the Implementation Under
        Test (IUT) contains the correct call status information, then click Ok.
        """

        return "OK"

    @assert_description
    def TSC_impair_ag_signal_expect_no_notification(self, **kwargs: Any) -> str:
        """
        Impair the signal to the AG so that a reduction in signal strength can
        be observed. Then, click OK.
        """

        return "OK"

    @assert_description
    @run_in_background
    def TSC_hf_iut_enable_call_last(self, pts_addr: bytes, **kwargs: Any) -> None:
        """
        Click Ok, then place an outgoing call to the last number dialed on the
        Implementation Under Test (IUT).
        """
        assert self.connection is not None
        self.hfp.MakeCallAsHandsfree(connection=self.connection, number="123")

    @assert_description
    def TSC_hf_disable_ecnr(self, **kwargs: Any) -> str:
        """
        Using the Implemenation Under Test (IUT), disable  EC/NR, then click Ok.
        """

        return "OK"

    @assert_description
    @run_in_background
    def TSC_ag_iut_answer_call(self, **kwargs: Any) -> None:
        """
        Click Ok, then answer the incoming call on the Implementation Under Test
        (IUT).
        """
        self.telecom.AnswerCall()

    @assert_description
    def TSC_verify_iut_ignore_wrong_bind(self, **kwargs: Any) -> str:
        """
        Verify IUT ignores unkown or unexpected indication code. Then click OK.
        """

        return "OK"

    def _auto_confirm_requests(self, times: int | None = None) -> None:

        def task() -> None:
            cnt = 0
            pairing_events: StreamStream[PairingEventAnswer,
                                         PairingEvent] = self.security.OnPairing()
            for event in pairing_events:
                if event.WhichOneof("method") in {"just_works", "numeric_comparison"}:
                    if times is None or cnt < times:
                        cnt += 1
                        pairing_events.send(PairingEventAnswer(event=event, confirm=True))

        threading.Thread(target=task, daemon=True).start()
