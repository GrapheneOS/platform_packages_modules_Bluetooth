/*
 * Copyright (C) 2021 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#pragma once

#include <gmock/gmock.h>

#include <cstdint>

#include "hci/address.h"
#include "hci/controller.h"
#include "hci/hci_packets.h"
#include "hci/le_rand_callback.h"

// Unit test interfaces
namespace bluetooth {
namespace hci {
namespace testing {

class MockController : public Controller {
public:
  // clang-format off
  MOCK_METHOD(void, RegisterCompletedAclPacketsCallback,
              (CompletedAclPacketsCallback cb), (override));
  MOCK_METHOD(void, UnregisterCompletedAclPacketsCallback, (), (override));
  MOCK_METHOD(void, RegisterCompletedMonitorAclPacketsCallback,
              (CompletedAclPacketsCallback cb), (override));
  MOCK_METHOD(void, UnregisterCompletedMonitorAclPacketsCallback, (), (override));
  MOCK_METHOD(LocalVersionInformation, GetLocalVersionInformation, (), (const, override));
  MOCK_METHOD(bool, SupportsSimplePairing, (), (const, override));
  MOCK_METHOD(bool, SupportsSecureConnections, (), (const, override));
  MOCK_METHOD(bool, SupportsSimultaneousLeBrEdr, (), (const, override));
  MOCK_METHOD(bool, SupportsInterlacedInquiryScan, (), (const, override));
  MOCK_METHOD(bool, SupportsRssiWithInquiryResults, (), (const, override));
  MOCK_METHOD(bool, SupportsExtendedInquiryResponse, (), (const, override));
  MOCK_METHOD(bool, SupportsRoleSwitch, (), (const, override));
  MOCK_METHOD(bool, Supports3SlotPackets, (), (const, override));
  MOCK_METHOD(bool, Supports5SlotPackets, (), (const, override));
  MOCK_METHOD(bool, SupportsClassic2mPhy, (), (const, override));
  MOCK_METHOD(bool, SupportsClassic3mPhy, (), (const, override));
  MOCK_METHOD(bool, Supports3SlotEdrPackets, (), (const, override));
  MOCK_METHOD(bool, Supports5SlotEdrPackets, (), (const, override));
  MOCK_METHOD(bool, SupportsSco, (), (const, override));
  MOCK_METHOD(bool, SupportsHv2Packets, (), (const, override));
  MOCK_METHOD(bool, SupportsHv3Packets, (), (const, override));
  MOCK_METHOD(bool, SupportsEv3Packets, (), (const, override));
  MOCK_METHOD(bool, SupportsEv4Packets, (), (const, override));
  MOCK_METHOD(bool, SupportsEv5Packets, (), (const, override));
  MOCK_METHOD(bool, SupportsEsco2mPhy, (), (const, override));
  MOCK_METHOD(bool, SupportsEsco3mPhy, (), (const, override));
  MOCK_METHOD(bool, Supports3SlotEscoEdrPackets, (), (const, override));
  MOCK_METHOD(bool, SupportsHoldMode, (), (const, override));
  MOCK_METHOD(bool, SupportsSniffMode, (), (const, override));
  MOCK_METHOD(bool, SupportsParkMode, (), (const, override));
  MOCK_METHOD(bool, SupportsNonFlushablePb, (), (const, override));
  MOCK_METHOD(bool, SupportsSniffSubrating, (), (const, override));
  MOCK_METHOD(bool, SupportsEncryptionPause, (), (const, override));
  MOCK_METHOD(bool, SupportsBle, (), (const, override));

  MOCK_METHOD(bool, SupportsBleEncryption, (), (const, override));
  MOCK_METHOD(bool, SupportsBleConnectionParametersRequest,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleExtendedReject, (), (const, override));
  MOCK_METHOD(bool, SupportsBlePeripheralInitiatedFeaturesExchange,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBlePing, (), (const, override));
  MOCK_METHOD(bool, SupportsBleDataPacketLengthExtension,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBlePrivacy, (), (const, override));
  MOCK_METHOD(bool, SupportsBleExtendedScannerFilterPolicies,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBle2mPhy, (), (const, override));
  MOCK_METHOD(bool, SupportsBleStableModulationIndexTx,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleStableModulationIndexRx,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleCodedPhy, (), (const, override));
  MOCK_METHOD(bool, SupportsBleExtendedAdvertising, (), (const, override));
  MOCK_METHOD(bool, SupportsBlePeriodicAdvertising, (), (const, override));
  MOCK_METHOD(bool, SupportsBleChannelSelectionAlgorithm2, (), (const, override));
  MOCK_METHOD(bool, SupportsBlePowerClass1, (), (const, override));
  MOCK_METHOD(bool, SupportsBleMinimumUsedChannels, (), (const, override));
  MOCK_METHOD(bool, SupportsBleConnectionCteRequest,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleConnectionCteResponse,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleConnectionlessCteTransmitter,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleConnectionlessCteReceiver,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleAntennaSwitchingDuringCteTx,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleAntennaSwitchingDuringCteRx,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleReceivingConstantToneExtensions,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBlePeriodicAdvertisingSyncTransferSender,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBlePeriodicAdvertisingSyncTransferRecipient,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleSleepClockAccuracyUpdates,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleRemotePublicKeyValidation,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleConnectedIsochronousStreamCentral,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleConnectedIsochronousStreamPeripheral,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleIsochronousBroadcaster,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleSynchronizedReceiver,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleIsochronousChannelsHostSupport,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBlePowerControlRequest, (), (const, override));
  MOCK_METHOD(bool, SupportsBlePowerChangeIndication, (), (const, override));
  MOCK_METHOD(bool, SupportsBlePathLossMonitoring, (), (const, override));
  MOCK_METHOD(bool, SupportsBlePeriodicAdvertisingAdi,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleConnectionSubrating, (), (const, override));
  MOCK_METHOD(bool, SupportsBleConnectionSubratingHost,
              (), (const, override));
  MOCK_METHOD(bool, SupportsBleChannelSounding, (), (const, override));
  MOCK_METHOD(bool, SupportsCisTransportLatencyChangeHostSupport,
              (), (const, override));
  MOCK_METHOD(bool, SupportsCisTransportLatencyChange,
              (), (const, override));
  MOCK_METHOD(bool, SupportsCisParameterUpdateHostSupport,
              (), (const, override));
  MOCK_METHOD(bool, SupportsCisParameterUpdate,
              (), (const, override));
  MOCK_METHOD(uint8_t, GetCisUpdateCapabilities, (), (const, override));
  MOCK_METHOD(bool, SupportsBleHighDataThroughputPhy,
              (), (const, override));
  MOCK_METHOD(uint16_t, GetAclPacketLength, (), (const, override));
  MOCK_METHOD(uint16_t, GetNumAclPacketBuffers, (), (const, override));
  MOCK_METHOD(uint8_t, GetScoPacketLength, (), (const, override));
  MOCK_METHOD(uint16_t, GetNumScoPacketBuffers, (), (const, override));
  MOCK_METHOD(Address, GetMacAddress, (), (const, override));
  MOCK_METHOD(void, SetEventMask, (uint64_t event_mask), (override));
  MOCK_METHOD(void, Reset, (), (override));
  MOCK_METHOD(void, LeRand, (LeRandCallback cb), (override));
  MOCK_METHOD(void, SetEventFilterClearAll, (), (override));
  MOCK_METHOD(void, SetEventFilterInquiryResultAllDevices, (), (override));
  MOCK_METHOD(void, SetEventFilterInquiryResultClassOfDevice,
              (ClassOfDevice class_of_device, ClassOfDevice class_of_device_mask), (override));
  MOCK_METHOD(void, SetEventFilterInquiryResultAddress, (Address address), (override));
  MOCK_METHOD(void, SetEventFilterConnectionSetupAllDevices,
              (AutoAcceptFlag auto_accept_flag), (override));
  MOCK_METHOD(void, SetEventFilterConnectionSetupClassOfDevice,
              (ClassOfDevice class_of_device, ClassOfDevice class_of_device_mask,
               AutoAcceptFlag auto_accept_flag), (override));
  MOCK_METHOD(void, SetEventFilterConnectionSetupAddress,
              (Address address, AutoAcceptFlag auto_accept_flag), (override));
  MOCK_METHOD(void, WriteLocalName, (std::string local_name), (override));
  MOCK_METHOD(void, HostBufferSize,
              (uint16_t host_acl_data_packet_length, uint8_t host_synchronous_data_packet_length,
               uint16_t host_total_num_acl_data_packets,
               uint16_t host_total_num_synchronous_data_packets), (override));
  // LE controller commands
  MOCK_METHOD(void, LeSetEventMask, (uint64_t le_event_mask), (override));
  MOCK_METHOD(LeBufferSize, GetLeBufferSize, (), (const, override));
  MOCK_METHOD(uint64_t, GetLeSupportedStates, (), (const, override));
  MOCK_METHOD(LeBufferSize, GetControllerIsoBufferSize, (), (const, override));
  MOCK_METHOD(uint64_t, GetControllerLeLocalSupportedFeatures, (), (const, override));
  MOCK_METHOD(uint8_t, GetLeFilterAcceptListSize, (), (const, override));
  MOCK_METHOD(uint8_t, GetLeResolvingListSize, (), (const, override));
  MOCK_METHOD(LeMaximumDataLength, GetLeMaximumDataLength, (), (const, override));
  MOCK_METHOD(LeMaximumDataLengthV2, GetLeMaximumDataLengthV2,
              (uint8_t phy_selected), (const, override));
  MOCK_METHOD(uint16_t, GetLeMaximumAdvertisingDataLength, (), (const, override));
  MOCK_METHOD(uint16_t, GetLeSuggestedDefaultDataLength, (), (const, override));
  MOCK_METHOD(uint16_t, GetLeSuggestedDefaultDataLengthV2, (), (const, override));
  MOCK_METHOD(uint8_t, GetLeNumberOfSupportedAdvertisingSets, (), (const, override));
  MOCK_METHOD(uint8_t, GetLePeriodicAdvertiserListSize, (), (const, override));
  MOCK_METHOD(std::vector<uint8_t>, GetLocalSupportedBrEdrCodecIds, (), (const, override));
  MOCK_METHOD(VendorCapabilities, GetVendorCapabilities, (), (const, override));
  MOCK_METHOD(bool, IsSupported, (OpCode op_code), (const, override));
  MOCK_METHOD(bool, IsRpaGenerationSupported, (), (const, override));
  MOCK_METHOD(bool, IsLeHdtSupported, (), (const, override));

  MOCK_METHOD(uint32_t, GetDabSupportedCodecs, (), (const, override));
  MOCK_METHOD((const std::array<DynamicAudioBufferCodecCapability, 32>&), GetDabCodecCapabilities,
              (), (const, override));
  MOCK_METHOD(void, SetDabAudioBufferTime, (uint16_t buffer_time_ms), (override));
  // clang-format on
};

}  // namespace testing
}  // namespace hci
}  // namespace bluetooth
