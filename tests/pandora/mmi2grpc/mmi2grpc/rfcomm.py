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
"""Rfcomm proxy module."""

import sys
import threading
from typing import Any, Optional

import grpc
from mmi2grpc._helpers import assert_description
from mmi2grpc._proxy import ProfileProxy
from pandora.host_grpc import Host
from pandora.rfcomm_grpc import RFCOMM


class RFCOMMProxy(ProfileProxy):

    # The UUID for Serial-Port Profile
    SPP_UUID = "00001101-0000-1000-8000-00805f9b34fb"
    # TSPX_SERVICE_NAME_TESTER
    SERVICE_NAME = "COM5"

    def __init__(self, channel: grpc.Channel) -> None:
        super().__init__(channel)
        self.rfcomm = RFCOMM(channel)
        self.host = Host(channel)
        self.server: Optional[Any] = None
        self.connection: Optional[Any] = None

    @assert_description
    def TSC_RFCOMM_mmi_iut_initiate_slc(self, pts_addr: bytes, test: str, **kwargs) -> str:
        """
        Take action to initiate an RFCOMM service level connection (l2cap).
        """

        try:
            self.connection = self.rfcomm.ConnectToServer(address=pts_addr,
                                                          uuid=self.SPP_UUID).connection
        except Exception as e:
            if test == "RFCOMM/DEVA/RFC/BV-01-C":
                print(f'{test}: PTS disconnected as expected', file=sys.stderr)
                return "OK"
            else:
                print(f'{test}: PTS disconnected unexpectedly', file=sys.stderr)
                raise e
        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_iut_accept_slc(self, pts_addr: bytes, **kwargs) -> str:
        """
        Take action to accept the RFCOMM service level connection from the
        tester.
        """

        self.server = self.rfcomm.StartServer(uuid=self.SPP_UUID, name=self.SERVICE_NAME).server

        _ = self.host.WaitConnection(address=pts_addr).connection

        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_iut_accept_sabm(self, test: str, **kwargs) -> str:
        """
        Take action to accept the SABM operation initiated by the tester.

        Note:
        Make sure that the RFCOMM server channel is set correctly in
        TSPX_server_channel_iut
        """

        def accept_connection():
            self.connection = self.rfcomm.AcceptConnection(server=self.server).connection

        if test in [
                "RFCOMM/DEVA-DEVB/RFC/BV-03-C",
                "RFCOMM/DEVA-DEVB/RFC/BV-11-C",
                "RFCOMM/DEVA-DEVB/RFC/BV-15-C",
                "RFCOMM/DEVA-DEVB/RFC/BV-17-C",
                "RFCOMM/DEVA-DEVB/RFC/BV-19-C",
                "RFCOMM/DEVB/RFC/BV-02-C",
        ]:
            # For the tests listed above, the PTS does not complete the service
            # level connection but only executes part of the setup.
            threading.Thread(target=accept_connection).start()
        else:
            accept_connection()

        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_iut_respond_PN(self, **kwargs) -> str:
        """
        Take action to respond PN.
        """

        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_iut_initiate_sabm_control_channel(self, **kwargs) -> str:
        """
        Take action to initiate an SABM operation for the RFCOMM control
        channel.
        """

        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_iut_initiate_PN(self, **kwargs) -> str:
        """
        Take action to initiate PN.
        """

        return "OK"

    def TSC_RFCOMM_mmi_iut_initiate_sabm_data_channel(self, **kwargs) -> str:
        """
        Take action to initiate an SABM operation for an RFCOMM data channel.
        Note: RFCOMM server channel can be found on PTS's SDP record
        """

        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_iut_accept_disc(self, **kwargs) -> str:
        """
        Take action to accept the DISC operation initiated by the tester.
        """

        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_iut_accept_data_link_connection(self, **kwargs) -> str:
        """
        Take action to accept a new DLC initiated by the tester.
        """

        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_iut_initiate_close_session(self, **kwargs) -> str:
        """
        Take action to close the RFCOMM session.
        """

        self.rfcomm.Disconnect(connection=self.connection)

        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_iut_respond_RLS(self, **kwargs) -> str:
        """
        Take action to respond RLS command.
        """

        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_iut_initiate_MSC(self, **kwargs) -> str:
        """
        Take action to initiate MSC command.
        """

        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_iut_respond_RPN(self, **kwargs) -> str:
        """
        Take action to respond RPN.
        """

        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_iut_respond_NSC(self, **kwargs) -> str:
        """
        Take action to respond NSC.
        """

        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_iut_initiate_close_dlc(self, **kwargs) -> str:
        """
        Take action to close the DLC.
        """

        self.rfcomm.Disconnect(connection=self.connection)

        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_iut_respond_Test(self, **kwargs) -> str:
        """
        Take action to respond Test.
        """

        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_iut_respond_MSC(self, **kwargs) -> str:
        """
        Take action to respond MSC.
        """

        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_iut_send_data(self, **kwargs) -> str:
        """
        Take action to send data on the open DLC on PTS with at least 2 frames.
        """

        self.rfcomm.Send(connection=self.connection, data=b'Some data to send')
        self.rfcomm.Send(connection=self.connection, data=b'More data to send')
        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_user_wait_no_uih_data(self, **kwargs) -> str:
        """
        Please wait while the tester confirms no data is sent ...
        """

        return "OK"

    @assert_description
    def TSC_RFCOMM_mmi_iut_initiate_RLS_framing_error(self, **kwargs) -> str:
        """
        Take action to initiate RLS command with Framing Error status.
        """

        return "OK"
