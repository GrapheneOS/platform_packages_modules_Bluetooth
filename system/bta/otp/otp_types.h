/*
 * Copyright (C) 2026 The Android Open Source Project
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

#include <bluetooth/types/uuid.h>

#include <cstdint>
#include <string>

namespace bluetooth {
namespace otp {

struct ObjectMetadata {
  uint64_t object_id = 0;
  std::string name = "";
  bluetooth::Uuid type = bluetooth::Uuid::kEmpty;
  uint32_t current_size = 0;
  uint32_t allocated_size = 0;
  uint32_t properties = 0;
};

// Service UUID for the Object Transfer Service
static constexpr bluetooth::Uuid kObjectTransferServiceUuid = bluetooth::Uuid::From16Bit(0x1825);
static constexpr bluetooth::Uuid kClientCharConfigUuid = bluetooth::Uuid::From16Bit(0x2902);
static constexpr uint16_t kOtsL2capPsm = 0x0025;

// Object Transfer Service Characteristics
static constexpr bluetooth::Uuid kOtsFeatureUuid = bluetooth::Uuid::From16Bit(0x2ABD);
static constexpr bluetooth::Uuid kObjectNameUuid = bluetooth::Uuid::From16Bit(0x2ABE);
static constexpr bluetooth::Uuid kObjectTypeUuid = bluetooth::Uuid::From16Bit(0x2ABF);
static constexpr bluetooth::Uuid kObjectSizeUuid = bluetooth::Uuid::From16Bit(0x2AC0);
static constexpr bluetooth::Uuid kObjectIdUuid = bluetooth::Uuid::From16Bit(0x2AC3);
static constexpr bluetooth::Uuid kObjectPropertiesUuid = bluetooth::Uuid::From16Bit(0x2AC4);
static constexpr bluetooth::Uuid kObjectActionControlPointUuid = bluetooth::Uuid::From16Bit(0x2AC5);
static constexpr bluetooth::Uuid kObjectListControlPointUuid = bluetooth::Uuid::From16Bit(0x2AC6);
static constexpr bluetooth::Uuid kObjectListFilterUuid = bluetooth::Uuid::From16Bit(0x2AC7);
static constexpr bluetooth::Uuid kObjectChangedUuid = bluetooth::Uuid::From16Bit(0x2AC8);

static constexpr uint16_t kInvalidGattHandle = 0x0000;

// OACP Opcodes
static constexpr uint8_t kOacpOpcodeRead = 0x05;
static constexpr uint8_t kOacpOpcodeAbort = 0x07;
static constexpr uint8_t kOacpOpcodeResponseCode = 0x60;

// OLCP Opcodes
static constexpr uint8_t kOlcpOpcodeFirst = 0x01;
static constexpr uint8_t kOlcpOpcodeLast = 0x02;
static constexpr uint8_t kOlcpOpcodePrevious = 0x03;
static constexpr uint8_t kOlcpOpcodeNext = 0x04;
static constexpr uint8_t kOlcpOpcodeGoto = 0x05;
static constexpr uint8_t kOlcpOpcodeResponseCode = 0x70;

// Object List Filter values
static constexpr uint8_t kObjectListFilterNoFilter = 0x00;

enum class OtsStatus : uint8_t {
  SUCCESS = 0x00,
  UNSUPPORTED_FEATURES = 0x01,
  BUSY = 0x02,
  SELECTION_FAILED = 0x03,
  METADATA_READ_FAILED = 0x04,
  READ_FAILED = 0x05,
  ABORT_FAILED = 0x06,
  DISCOVERY_COMPLETE = 0x07,
  DISCOVERY_ABORTED = 0x08,
};

// OTS Feature & Properties bitmasks (Bluetooth SIG OTS v1.0)
static constexpr uint32_t kOacpFeatureReadSupport = 0x00000010;
static constexpr uint32_t kOacpFeatureAbortSupport = 0x00000200;

static constexpr uint32_t kOlcpFeatureGotoSupport = 0x00000001;

static constexpr uint32_t kObjectPropertyReadSupport = 0x00000004;

// Characteristic value lengths
static constexpr uint8_t kOtsFeaturesLen = 8;
static constexpr uint8_t kObjectSizeLen = 8;
static constexpr uint8_t kObjectPropertiesLen = 4;
static constexpr uint8_t kObjectIdLen = 6;
static constexpr uint8_t kUuid16Len = 2;
static constexpr uint8_t kUuid128Len = 16;
static constexpr uint8_t kOacpIndicationMinLen = 3;
static constexpr uint8_t kOlcpIndicationMinLen = 3;
static constexpr uint8_t kObjectChangedNotificationLen = 7;
static constexpr uint8_t kOlcpGotoLen = 7;
static constexpr uint8_t kOacpReadLen = 9;

// Characteristic value indices & offsets
static constexpr uint8_t kOtsFeaturesOacpIndex = 0;
static constexpr uint8_t kOtsFeaturesOlcpIndex = 4;
static constexpr uint8_t kOtsObjectSizeCurrentIndex = 0;
static constexpr uint8_t kOtsObjectSizeAllocatedIndex = 4;
static constexpr uint8_t kOtsObjectPropertiesIndex = 0;
static constexpr uint8_t kOtsObjectIdIndex = 0;

// Indication & Notification field indices
static constexpr uint8_t kOtsIndicationOpcodeIndex = 0;
static constexpr uint8_t kOtsIndicationReqOpcodeIndex = 1;
static constexpr uint8_t kOtsIndicationResultCodeIndex = 2;
static constexpr uint8_t kOtsObjectChangedFlagsIndex = 0;
static constexpr uint8_t kOtsObjectChangedIdIndex = 1;

// Shift & Byte constants
static constexpr uint8_t kBitsPerByte = 8;
static constexpr uint8_t kByteMask = 0xFF;
static constexpr uint8_t kUint32Len = 4;

// Object Changed Flags
static constexpr uint8_t kObjectChangedFlagSourceClient = 0x01;
static constexpr uint8_t kObjectChangedFlagContentsChanged = 0x02;
static constexpr uint8_t kObjectChangedFlagMetadataChanged = 0x04;
static constexpr uint8_t kObjectChangedFlagObjectCreated = 0x08;
static constexpr uint8_t kObjectChangedFlagObjectDeleted = 0x10;

// OACP Result Codes
enum class OacpResultCode : uint8_t {
  SUCCESS = 0x01,
  OPCODE_NOT_SUPPORTED = 0x02,
  INVALID_PARAMETER = 0x03,
  INSUFFICIENT_RESOURCES = 0x04,
  INVALID_OBJECT = 0x05,
  CHANNEL_UNAVAILABLE = 0x06,
  UNSUPPORTED_TYPE = 0x07,
  PROCEDURE_NOT_PERMITTED = 0x08,
  OBJECT_LOCKED = 0x09,
  OPERATION_FAILED = 0x0A,
};

// OLCP Result Codes
enum class OlcpResultCode : uint8_t {
  SUCCESS = 0x01,
  OPCODE_NOT_SUPPORTED = 0x02,
  INVALID_PARAMETER = 0x03,
  OPERATION_FAILED = 0x04,
  OUT_OF_BOUNDS = 0x05,
  TOO_MANY_OBJECTS = 0x06,
  NO_OBJECT = 0x07,
  OBJECT_ID_NOT_FOUND = 0x08,
};

}  // namespace otp
}  // namespace bluetooth
