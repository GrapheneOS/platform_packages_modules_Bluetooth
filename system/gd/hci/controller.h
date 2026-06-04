/*
 * Copyright (C) 2023 The Android Open Source Project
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

#include "common/contextual_callback.h"
#include "hci/address.h"
#include "hci/class_of_device.h"
#include "hci/hci_packets.h"
#include "hci/le_rand_callback.h"

namespace bluetooth {
namespace hci {

class Controller {
public:
  static constexpr uint64_t kDefaultEventMask = 0x3dbfffffffffffff;
  static constexpr uint64_t kDefaultEventMaskPage2 = 0x2000000;
  // TODO(b/519140077): Reserved bits, check value of final spec from SIG
  // Bit 60: HCI_Encryption_Key_Refresh_Complete [v2]
  // Bit 61: HCI_Encryption_Change [v3]
  static constexpr uint64_t kHdtEventMaskPage2 = 0x3000000000000000;
  static constexpr uint64_t kDefaultLeEventMask = 0x000000077f02fe7f;
  static constexpr uint64_t kLeCSEventMask = 0x0007f80000000000;
  // TODO(b/513494906): Update temporary assigned numbers
  // Bit 56: LE CIS Update event. Note: This is for LE Event Mask (standard),
  // which is distinct from LL Features bit 56 (reserved/vendor-specific).
  // Bit 58: LE Update CIG Peripheral Request event
  // Bit 59: LE CIS Established [v3] event
  static constexpr uint64_t kLeIPUEventMask = 0x0D00000000000000;

  // TODO(b/519140077): Reserved bits, check value of final spec from SIG
  // Bit 57: HCI_LE_Data_Length_Change [v2]
  // Bit 62: HCI_LE_Create_BIG_Complete [v2]
  static constexpr uint64_t kLeHDTEventMask = 0x4200000000000000;

  Controller() = default;
  virtual ~Controller() = default;

  /// Write debug information relevant for the controller interface
  /// to the dumpsys output file descriptor.
  virtual void Dump(int /*fd*/) const {}

  using CompletedAclPacketsCallback =
          common::ContextualCallback<void(uint16_t /* handle */, uint16_t /* num_packets */)>;
  virtual void RegisterCompletedAclPacketsCallback(CompletedAclPacketsCallback cb) = 0;

  virtual void UnregisterCompletedAclPacketsCallback() = 0;

  virtual void RegisterCompletedMonitorAclPacketsCallback(CompletedAclPacketsCallback cb) = 0;
  virtual void UnregisterCompletedMonitorAclPacketsCallback() = 0;

  virtual LocalVersionInformation GetLocalVersionInformation() const = 0;

  virtual bool SupportsSimplePairing() const = 0;
  virtual bool SupportsSecureConnections() const = 0;
  virtual bool SupportsSimultaneousLeBrEdr() const = 0;
  virtual bool SupportsInterlacedInquiryScan() const = 0;
  virtual bool SupportsRssiWithInquiryResults() const = 0;
  virtual bool SupportsExtendedInquiryResponse() const = 0;
  virtual bool SupportsRoleSwitch() const = 0;
  virtual bool Supports3SlotPackets() const = 0;
  virtual bool Supports5SlotPackets() const = 0;
  virtual bool SupportsClassic2mPhy() const = 0;
  virtual bool SupportsClassic3mPhy() const = 0;
  virtual bool Supports3SlotEdrPackets() const = 0;
  virtual bool Supports5SlotEdrPackets() const = 0;
  virtual bool SupportsSco() const = 0;
  virtual bool SupportsHv2Packets() const = 0;
  virtual bool SupportsHv3Packets() const = 0;
  virtual bool SupportsEv3Packets() const = 0;
  virtual bool SupportsEv4Packets() const = 0;
  virtual bool SupportsEv5Packets() const = 0;
  virtual bool SupportsEsco2mPhy() const = 0;
  virtual bool SupportsEsco3mPhy() const = 0;
  virtual bool Supports3SlotEscoEdrPackets() const = 0;
  virtual bool SupportsHoldMode() const = 0;
  virtual bool SupportsSniffMode() const = 0;
  virtual bool SupportsParkMode() const = 0;
  virtual bool SupportsNonFlushablePb() const = 0;
  virtual bool SupportsSniffSubrating() const = 0;
  virtual bool SupportsEncryptionPause() const = 0;
  virtual bool SupportsBle() const = 0;

  virtual bool SupportsBleEncryption() const = 0;
  virtual bool SupportsBleConnectionParametersRequest() const = 0;
  virtual bool SupportsBleExtendedReject() const = 0;
  virtual bool SupportsBlePeripheralInitiatedFeaturesExchange() const = 0;
  virtual bool SupportsBlePing() const = 0;
  virtual bool SupportsBleDataPacketLengthExtension() const = 0;
  virtual bool SupportsBlePrivacy() const = 0;
  virtual bool SupportsBleExtendedScannerFilterPolicies() const = 0;
  virtual bool SupportsBle2mPhy() const = 0;
  virtual bool SupportsBleStableModulationIndexTx() const = 0;
  virtual bool SupportsBleStableModulationIndexRx() const = 0;
  virtual bool SupportsBleCodedPhy() const = 0;
  virtual bool SupportsBleExtendedAdvertising() const = 0;
  virtual bool SupportsBlePeriodicAdvertising() const = 0;
  virtual bool SupportsBleChannelSelectionAlgorithm2() const = 0;
  virtual bool SupportsBlePowerClass1() const = 0;
  virtual bool SupportsBleMinimumUsedChannels() const = 0;
  virtual bool SupportsBleConnectionCteRequest() const = 0;
  virtual bool SupportsBleConnectionCteResponse() const = 0;
  virtual bool SupportsBleConnectionlessCteTransmitter() const = 0;
  virtual bool SupportsBleConnectionlessCteReceiver() const = 0;
  virtual bool SupportsBleAntennaSwitchingDuringCteTx() const = 0;
  virtual bool SupportsBleAntennaSwitchingDuringCteRx() const = 0;
  virtual bool SupportsBleReceivingConstantToneExtensions() const = 0;
  virtual bool SupportsBlePeriodicAdvertisingSyncTransferSender() const = 0;
  virtual bool SupportsBlePeriodicAdvertisingSyncTransferRecipient() const = 0;
  virtual bool SupportsBleSleepClockAccuracyUpdates() const = 0;
  virtual bool SupportsBleRemotePublicKeyValidation() const = 0;
  virtual bool SupportsBleConnectedIsochronousStreamCentral() const = 0;
  virtual bool SupportsBleConnectedIsochronousStreamPeripheral() const = 0;
  virtual bool SupportsBleIsochronousBroadcaster() const = 0;
  virtual bool SupportsBleSynchronizedReceiver() const = 0;
  virtual bool SupportsBleIsochronousChannelsHostSupport() const = 0;
  virtual bool SupportsBlePowerControlRequest() const = 0;
  virtual bool SupportsBlePowerChangeIndication() const = 0;
  virtual bool SupportsBlePathLossMonitoring() const = 0;
  virtual bool SupportsBlePeriodicAdvertisingAdi() const = 0;
  virtual bool SupportsBleConnectionSubrating() const = 0;
  virtual bool SupportsBleConnectionSubratingHost() const = 0;
  virtual bool SupportsBleChannelSounding() const = 0;
  virtual bool SupportsCisTransportLatencyChangeHostSupport() const = 0;
  virtual bool SupportsCisTransportLatencyChange() const = 0;
  virtual bool SupportsCisParameterUpdateHostSupport() const = 0;
  virtual bool SupportsCisParameterUpdate() const = 0;
  virtual bool SupportsBleHighDataThroughputPhy() const = 0;

  virtual uint16_t GetAclPacketLength() const = 0;

  virtual uint16_t GetNumAclPacketBuffers() const = 0;

  virtual uint8_t GetScoPacketLength() const = 0;

  virtual uint16_t GetNumScoPacketBuffers() const = 0;

  virtual Address GetMacAddress() const = 0;

  virtual void SetEventMask(uint64_t event_mask) = 0;

  virtual void Reset() = 0;

  virtual void LeRand(LeRandCallback cb) = 0;

  virtual void SetEventFilterClearAll() = 0;

  virtual void SetEventFilterInquiryResultAllDevices() = 0;

  virtual void SetEventFilterInquiryResultClassOfDevice(ClassOfDevice class_of_device,
                                                        ClassOfDevice class_of_device_mask) = 0;

  virtual void SetEventFilterInquiryResultAddress(Address address) = 0;

  virtual void SetEventFilterConnectionSetupAllDevices(AutoAcceptFlag auto_accept_flag) = 0;

  virtual void SetEventFilterConnectionSetupClassOfDevice(ClassOfDevice class_of_device,
                                                          ClassOfDevice class_of_device_mask,
                                                          AutoAcceptFlag auto_accept_flag) = 0;

  virtual void SetEventFilterConnectionSetupAddress(Address address,
                                                    AutoAcceptFlag auto_accept_flag) = 0;

  virtual void WriteLocalName(std::string local_name) = 0;

  virtual void HostBufferSize(uint16_t host_acl_data_packet_length,
                              uint8_t host_synchronous_data_packet_length,
                              uint16_t host_total_num_acl_data_packets,
                              uint16_t host_total_num_synchronous_data_packets) = 0;

  // LE controller commands
  virtual void LeSetEventMask(uint64_t le_event_mask) = 0;

  virtual LeBufferSize GetLeBufferSize() const = 0;

  virtual uint64_t GetLeSupportedStates() const = 0;

  virtual LeBufferSize GetControllerIsoBufferSize() const = 0;

  virtual uint64_t GetControllerLeLocalSupportedFeatures() const = 0;

  virtual uint8_t GetLeFilterAcceptListSize() const = 0;

  virtual uint8_t GetLeResolvingListSize() const = 0;

  virtual LeMaximumDataLength GetLeMaximumDataLength() const = 0;

  virtual uint16_t GetLeMaximumAdvertisingDataLength() const = 0;

  virtual uint16_t GetLeSuggestedDefaultDataLength() const = 0;

  virtual uint16_t GetLeSuggestedDefaultDataLengthV2() const = 0;

  virtual uint8_t GetLeNumberOfSupportedAdvertisingSets() const = 0;

  virtual uint8_t GetLePeriodicAdvertiserListSize() const = 0;

  virtual uint8_t GetCisUpdateCapabilities() const = 0;

  // 7.4.8 Read Local Supported Codecs command v1 only returns codecs on the BR/EDR transport
  virtual std::vector<uint8_t> GetLocalSupportedBrEdrCodecIds() const = 0;

  struct VendorCapabilities {
    uint8_t is_supported_;
    uint8_t max_advt_instances_;
    uint8_t offloaded_resolution_of_private_address_;
    uint16_t total_scan_results_storage_;
    uint8_t max_irk_list_sz_;
    uint8_t filtering_support_;
    uint8_t max_filter_;
    uint8_t activity_energy_info_support_;
    uint16_t version_supported_;
    uint16_t total_num_of_advt_tracked_;
    uint8_t extended_scan_support_;
    uint8_t debug_logging_supported_;
    uint8_t le_address_generation_offloading_support_;
    uint32_t a2dp_source_offload_capability_mask_;
    uint8_t bluetooth_quality_report_support_;
    uint32_t dynamic_audio_buffer_support_;
    uint8_t a2dp_offload_v2_support_;
    uint8_t iso_link_feedback_support_;
    uint8_t sniff_offload_support_;
    uint16_t big_set_channel_map_classification_support_;
    uint16_t vendor_connection_handle_min_;
    uint16_t vendor_connection_handle_max_;
    uint8_t connection_proximity_threshold_support_;
  };

  virtual uint32_t GetDabSupportedCodecs() const = 0;
  virtual const std::array<DynamicAudioBufferCodecCapability, 32>& GetDabCodecCapabilities()
          const = 0;

  virtual void SetDabAudioBufferTime(uint16_t buffer_time_ms) = 0;

  virtual VendorCapabilities GetVendorCapabilities() const = 0;

  virtual bool IsSupported(OpCode op_code) const = 0;

  virtual bool IsRpaGenerationSupported(void) const = 0;

  virtual bool IsLeHdtSupported(void) const = 0;

  virtual LeMaximumDataLengthV2 GetLeMaximumDataLengthV2(uint8_t phy_selected) const = 0;

  /* New Phy Parameters defined in the HCI_LE_Read_Maximum_Data_Length [v2] */
  static constexpr uint8_t kPhySelectSize = 6;
  static constexpr uint8_t kNoPhySelected = 0;
  static constexpr uint8_t k1MPhy = 1;
  static constexpr uint8_t k2MPhy = 2;
  static constexpr uint8_t kCodedPhy = 3;
  static constexpr uint8_t kPhyValueNotUsed = 4;
  static constexpr uint8_t kHdtPhy = 5;

  /* New Phy Parameters defined in the HCI_LE_Read_Suggested_Default_Data_Length [v2] */
  static constexpr uint8_t kReadGFSKPhy = 0;
  static constexpr uint8_t kReadHdtPhy = 1;
};

}  // namespace hci
}  // namespace bluetooth
