/*
 * Copyright (C) 2019 The Android Open Source Project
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

#include <vector>

#include "hci/address.h"
#include "hci/controller.h"
#include "hci/hci_interface.h"
#include "hci/hci_packets.h"
#include "hci/le_rand_callback.h"
#include "os/handler.h"

// TODO Remove this once all QTI specific hacks are removed.
#define LMP_COMPID_QTI 0x001D

namespace bluetooth {
namespace hci {

class ControllerImpl : public Controller {
public:
  ControllerImpl(os::Handler* handler, hci::HciInterface* hci_interface);
  ControllerImpl(const ControllerImpl&) = delete;
  ControllerImpl& operator=(const ControllerImpl&) = delete;

  void Dump(int fd) const override;

  ~ControllerImpl() override;

  void RegisterCompletedAclPacketsCallback(CompletedAclPacketsCallback cb) override;

  void UnregisterCompletedAclPacketsCallback() override;

  void RegisterCompletedMonitorAclPacketsCallback(CompletedAclPacketsCallback cb) override;
  void UnregisterCompletedMonitorAclPacketsCallback() override;

  LocalVersionInformation GetLocalVersionInformation() const override;

  bool SupportsSimplePairing() const override;
  bool SupportsSecureConnections() const override;
  bool SupportsSimultaneousLeBrEdr() const override;
  bool SupportsInterlacedInquiryScan() const override;
  bool SupportsRssiWithInquiryResults() const override;
  bool SupportsExtendedInquiryResponse() const override;
  bool SupportsRoleSwitch() const override;
  bool Supports3SlotPackets() const override;
  bool Supports5SlotPackets() const override;
  bool SupportsClassic2mPhy() const override;
  bool SupportsClassic3mPhy() const override;
  bool Supports3SlotEdrPackets() const override;
  bool Supports5SlotEdrPackets() const override;
  bool SupportsSco() const override;
  bool SupportsHv2Packets() const override;
  bool SupportsHv3Packets() const override;
  bool SupportsEv3Packets() const override;
  bool SupportsEv4Packets() const override;
  bool SupportsEv5Packets() const override;
  bool SupportsEsco2mPhy() const override;
  bool SupportsEsco3mPhy() const override;
  bool Supports3SlotEscoEdrPackets() const override;
  bool SupportsHoldMode() const override;
  bool SupportsSniffMode() const override;
  bool SupportsParkMode() const override;
  bool SupportsNonFlushablePb() const override;
  bool SupportsSniffSubrating() const override;
  bool SupportsEncryptionPause() const override;
  bool SupportsBle() const override;

  bool SupportsBleEncryption() const override;
  bool SupportsBleConnectionParametersRequest() const override;
  bool SupportsBleExtendedReject() const override;
  bool SupportsBlePeripheralInitiatedFeaturesExchange() const override;
  bool SupportsBlePing() const override;
  bool SupportsBleDataPacketLengthExtension() const override;
  bool SupportsBlePrivacy() const override;
  bool SupportsBleExtendedScannerFilterPolicies() const override;
  bool SupportsBle2mPhy() const override;
  bool SupportsBleStableModulationIndexTx() const override;
  bool SupportsBleStableModulationIndexRx() const override;
  bool SupportsBleCodedPhy() const override;
  bool SupportsBleExtendedAdvertising() const override;
  bool SupportsBlePeriodicAdvertising() const override;
  bool SupportsBleChannelSelectionAlgorithm2() const override;
  bool SupportsBlePowerClass1() const override;
  bool SupportsBleMinimumUsedChannels() const override;
  bool SupportsBleConnectionCteRequest() const override;
  bool SupportsBleConnectionCteResponse() const override;
  bool SupportsBleConnectionlessCteTransmitter() const override;
  bool SupportsBleConnectionlessCteReceiver() const override;
  bool SupportsBleAntennaSwitchingDuringCteTx() const override;
  bool SupportsBleAntennaSwitchingDuringCteRx() const override;
  bool SupportsBleReceivingConstantToneExtensions() const override;
  bool SupportsBlePeriodicAdvertisingSyncTransferSender() const override;
  bool SupportsBlePeriodicAdvertisingSyncTransferRecipient() const override;
  bool SupportsBleSleepClockAccuracyUpdates() const override;
  bool SupportsBleRemotePublicKeyValidation() const override;
  bool SupportsBleConnectedIsochronousStreamCentral() const override;
  bool SupportsBleConnectedIsochronousStreamPeripheral() const override;
  bool SupportsBleIsochronousBroadcaster() const override;
  bool SupportsBleSynchronizedReceiver() const override;
  bool SupportsBleIsochronousChannelsHostSupport() const override;
  bool SupportsBlePowerControlRequest() const override;
  bool SupportsBlePowerChangeIndication() const override;
  bool SupportsBlePathLossMonitoring() const override;
  bool SupportsBlePeriodicAdvertisingAdi() const override;
  bool SupportsBleConnectionSubrating() const override;
  bool SupportsBleConnectionSubratingHost() const override;
  bool SupportsBleChannelSounding() const override;
  bool SupportsCisTransportLatencyChangeHostSupport() const override;
  bool SupportsCisTransportLatencyChange() const override;
  bool SupportsCisParameterUpdateHostSupport() const override;
  bool SupportsCisParameterUpdate() const override;
  bool SupportsBleHighDataThroughputPhy() const override;

  uint16_t GetAclPacketLength() const override;

  uint16_t GetNumAclPacketBuffers() const override;

  uint8_t GetScoPacketLength() const override;

  uint16_t GetNumScoPacketBuffers() const override;

  Address GetMacAddress() const override;

  void SetEventMask(uint64_t event_mask) override;

  void Reset() override;

  void LeRand(LeRandCallback cb) override;

  void SetEventFilterClearAll() override;

  void SetEventFilterInquiryResultAllDevices() override;

  void SetEventFilterInquiryResultClassOfDevice(ClassOfDevice class_of_device,
                                                ClassOfDevice class_of_device_mask) override;

  void SetEventFilterInquiryResultAddress(Address address) override;

  void SetEventFilterConnectionSetupAllDevices(AutoAcceptFlag auto_accept_flag) override;

  void SetEventFilterConnectionSetupClassOfDevice(ClassOfDevice class_of_device,
                                                  ClassOfDevice class_of_device_mask,
                                                  AutoAcceptFlag auto_accept_flag) override;

  void SetEventFilterConnectionSetupAddress(Address address,
                                            AutoAcceptFlag auto_accept_flag) override;

  void WriteLocalName(std::string local_name) override;

  void HostBufferSize(uint16_t host_acl_data_packet_length,
                      uint8_t host_synchronous_data_packet_length,
                      uint16_t host_total_num_acl_data_packets,
                      uint16_t host_total_num_synchronous_data_packets) override;

  // LE controller commands
  void LeSetEventMask(uint64_t le_event_mask) override;

  LeBufferSize GetLeBufferSize() const override;

  uint64_t GetLeSupportedStates() const override;

  LeBufferSize GetControllerIsoBufferSize() const override;

  uint64_t GetControllerLeLocalSupportedFeatures() const override;

  uint8_t GetLeFilterAcceptListSize() const override;

  uint8_t GetLeResolvingListSize() const override;

  LeMaximumDataLength GetLeMaximumDataLength() const override;

  LeMaximumDataLengthV2 GetLeMaximumDataLengthV2(uint8_t phy_selected) const override;

  uint16_t GetLeMaximumAdvertisingDataLength() const override;

  uint16_t GetLeSuggestedDefaultDataLength() const override;

  uint16_t GetLeSuggestedDefaultDataLengthV2() const override;

  uint8_t GetLeNumberOfSupportedAdvertisingSets() const override;

  uint8_t GetLePeriodicAdvertiserListSize() const override;

  // 7.4.8 Read Local Supported Codecs command v1 only returns codecs on the BR/EDR transport
  std::vector<uint8_t> GetLocalSupportedBrEdrCodecIds() const override;

  VendorCapabilities GetVendorCapabilities() const override;

  uint8_t GetCisUpdateCapabilities() const override;

  uint32_t GetDabSupportedCodecs() const override;
  const std::array<DynamicAudioBufferCodecCapability, 32>& GetDabCodecCapabilities() const override;

  void SetDabAudioBufferTime(uint16_t buffer_time_ms) override;

  bool IsSupported(OpCode op_code) const override;

  static constexpr uint64_t kLeEventMask53 = 0x00000007ffffffff;
  static constexpr uint64_t kLeEventMask52 = 0x00000003ffffffff;
  static constexpr uint64_t kLeEventMask51 = 0x0000000000ffffff;
  static constexpr uint64_t kLeEventMask50 = 0x00000000000fffff;
  static constexpr uint64_t kLeEventMask42 = 0x00000000000003ff;
  static constexpr uint64_t kLeEventMask41 = 0x000000000000003f;

  static uint64_t MaskLeEventMask(HciVersion version, uint64_t mask);

  bool IsRpaGenerationSupported(void) const override;
  bool IsLeHdtSupported(void) const override;

private:
  virtual uint64_t GetLocalFeatures(uint8_t page_number) const;
  virtual uint64_t GetLocalLeFeatures() const;

  struct impl;
  std::unique_ptr<impl> impl_;
};

}  // namespace hci
}  // namespace bluetooth
