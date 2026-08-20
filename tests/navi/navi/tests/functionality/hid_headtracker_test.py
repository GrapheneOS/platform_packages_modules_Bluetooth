#  Copyright 2026 Google LLC
#
#  Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.
"""Tests for HID Headtracker implementation on Android."""

import struct

from bumble import hci
from bumble.profiles import bap
from bumble.profiles import le_audio
from bumble.profiles import pacs
from mobly import test_runner
from mobly import signals
from typing_extensions import override

from navi.bumble_ext import ascs
from navi.bumble_ext import hid
from navi.bumble_ext import pacs as pacs_ext
from navi.tests import navi_test_base
from navi.utils import android_constants
from navi.utils import bl4a_api

_VENDOR_COMPANY_ID_GOOGLE = 0x00E0
_HEADTRACKER_METADATA_LENGTH = 1
_HEADTRACKER_METADATA_TYPE_VALUE = 1

_AndroidProperty = android_constants.Property


class HidHeadtrackerTest(navi_test_base.TwoDevicesTestBase):

    def _setup_lea_services(self) -> None:
        self.ref.device.add_service(
            pacs_ext.make_pacs(source_pacs=[
                pacs.PacRecord(
                    coding_format=hci.CodingFormat(hci.CodecID.LC3),
                    codec_specific_capabilities=bap.CodecSpecificCapabilities(
                        supported_sampling_frequencies=(bap.SupportedSamplingFrequency.FREQ_16000 |
                                                        bap.SupportedSamplingFrequency.FREQ_32000 |
                                                        bap.SupportedSamplingFrequency.FREQ_48000),
                        supported_frame_durations=(
                            bap.SupportedFrameDuration.DURATION_7500_US_SUPPORTED |
                            bap.SupportedFrameDuration.DURATION_10000_US_SUPPORTED),
                        supported_audio_channel_count=[1],
                        min_octets_per_codec_frame=13,
                        max_octets_per_codec_frame=120,
                        supported_max_codec_frames_per_sdu=1,
                    ),
                ),
                pacs.PacRecord(
                    coding_format=hci.CodingFormat(
                        codec_id=hci.CodecID.VENDOR_SPECIFIC,
                        company_id=_VENDOR_COMPANY_ID_GOOGLE,
                        vendor_specific_codec_id=0x0002,
                    ),
                    codec_specific_capabilities=bap.CodecSpecificCapabilities(
                        supported_sampling_frequencies=bap.SupportedSamplingFrequency.FREQ_48000,
                        supported_frame_durations=(
                            bap.SupportedFrameDuration.DURATION_7500_US_SUPPORTED |
                            bap.SupportedFrameDuration.DURATION_10000_US_SUPPORTED),
                        supported_audio_channel_count=[1],
                        min_octets_per_codec_frame=13,
                        max_octets_per_codec_frame=120,
                        supported_max_codec_frames_per_sdu=1,
                    ),
                    metadata=le_audio.Metadata([
                        le_audio.Metadata.Entry(
                            le_audio.Metadata.Tag.VENDOR_SPECIFIC,
                            data=struct.pack(
                                "<HBBB",
                                _VENDOR_COMPANY_ID_GOOGLE,
                                _HEADTRACKER_METADATA_LENGTH,
                                _HEADTRACKER_METADATA_TYPE_VALUE,
                                hid.HeadtrackerTransport.ACL.value,
                            ),
                        )
                    ]),
                ),
            ],))
        self.ref.device.add_service(
            ascs.AudioStreamControlService(
                self.ref.device,
                sink_ase_id=[1],
                source_ase_id=[2],
            ))

    @override
    async def async_setup_class(self) -> None:
        await super().async_setup_class()
        if self.dut.device.adb.getprop(hid.PROPERTY_HID_HOST_SUPPORTED) != "true":
            raise signals.TestAbortClass("HID host is not supported on DUT")

        self.ref.config.cis_enabled = True
        self.ref.device.cis_enabled = True

        self.setprop_for_class_context(_AndroidProperty.LEAUDIO_BYPASS_ALLOW_LIST, "true")

    @override
    async def async_teardown_test(self) -> None:
        self.dut.bt.clearCompatibleSpatizlierDevices()
        await super().async_teardown_test()

    async def test_enable_headtracker(self) -> None:
        """Tests enabling headtracker.

    Test steps:
      1. Establish the HID connection between DUT and REF.
      2. Verify the HID connection is established.
      3. Verify the LE Audio connection is established.
      4. Add compatible spatizlier device.
      5. Verify the compatible spatizlier device is added.
      6. Enable headtracker.
      7. Verify the headtracker is enabled.
    """
        if not self.dut.is_le_audio_supported:
            raise signals.TestSkip("[DUT] Unicast client is not enabled")
        if self.dut.getprop("ro.audio.spatializer_enabled") != "true":
            raise signals.TestSkip("Spatializer is not enabled")

        self.dut.bt.setSpatializerEnabled(True)
        self.ref.device.add_service(hid.HeadtrackerService(self.ref.device))
        self._setup_lea_services()
        dut_hid_cb = self.dut.bl4a.register_callback(bl4a_api.Module.HID_HOST)
        dut_lea_cb = self.dut.bl4a.register_callback(bl4a_api.Module.LE_AUDIO)
        dut_ht_cb = self.dut.bl4a.register_callback(bl4a_api.Module.HEADTRACKER)
        self.test_case_context.enter_context(dut_hid_cb)
        self.test_case_context.enter_context(dut_lea_cb)
        self.test_case_context.enter_context(dut_ht_cb)

        self.logger.info("[DUT] Pair with REF")
        await self.le_connect_and_pair(hci.OwnAddressType.RANDOM, connect_profiles=True)
        self.logger.info("[DUT] Wait for HID connected")
        await dut_hid_cb.wait_for_event(
            bl4a_api.ProfileConnectionStateChanged(
                address=self.ref.random_address,
                state=android_constants.ConnectionState.CONNECTED,
            ),)
        self.logger.info("[DUT] Wait for LE Audio active device changed")
        await dut_lea_cb.wait_for_event(
            bl4a_api.ProfileActiveDeviceChanged(address=self.ref.random_address),)

        self.logger.info("[DUT] Add compatible spatizlier device")
        self.dut.bt.addCompatibleSpatizlierDevice(
            android_constants.AudioDeviceRole.OUTPUT,
            android_constants.AudioDeviceType.BLE_HEADSET,
            self.ref.random_address,
        )

        compatible_spatizlier_devices = self.dut.bt.getCompatibleSpatizlierDevices()
        self.logger.info(
            "[DUT] Compatible Spatizlier devices: %s",
            compatible_spatizlier_devices,
        )
        self.assertIn(self.ref.random_address, compatible_spatizlier_devices)

        self.logger.info("[DUT] Set headtracker enabled")
        self.dut.bt.setHeadtrackerEnabled(
            android_constants.AudioDeviceRole.OUTPUT,
            android_constants.AudioDeviceType.BLE_HEADSET,
            self.ref.random_address,
            True,
        )

        # Wait for headtracker to be available (dynamic sensor registration)
        self.logger.info("[DUT] Wait for headtracker to be available")
        await dut_ht_cb.wait_for_event(bl4a_api.HeadTrackerAvailableChanged(available=True))

        # TODO: Re-enable this check once the bug is fixed.
        # is_headtracker_enabled = self.dut.bt.getHeadtrackerEnabled(
        #     android_constants.AudioDeviceRole.OUTPUT,
        #     android_constants.AudioDeviceType.BLE_HEADSET,
        #     self.ref.random_address,
        # )
        # self.logger.info("[DUT] Is headtracker enabled: %s",
        # is_headtracker_enabled)
        # self.assertTrue(is_headtracker_enabled)


if __name__ == "__main__":
    test_runner.main()
