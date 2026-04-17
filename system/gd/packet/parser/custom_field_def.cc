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

#include "custom_field_def.h"

#include "util.h"

CustomFieldDef::CustomFieldDef(std::string name, std::string include)
    : TypeDef(name), include_(include) {}

CustomFieldDef::CustomFieldDef(std::string name, std::string include, int size)
    : TypeDef(name, size), include_(include) {
  if (size % 8 != 0) {
    ERROR() << "Custom fields must be byte aligned.";
  }
}

PacketField* CustomFieldDef::GetNewField(const std::string& name, ParseLocation loc) const {
  if (size_ == -1) {
    return new CustomField(name, name_, loc);
  } else {
    return new CustomFieldFixedSize(name, name_, size_, loc);
  }
}

TypeDef::Type CustomFieldDef::GetDefinitionType() const { return TypeDef::Type::CUSTOM; }

void CustomFieldDef::GenInclude(std::ostream& s) const {
  s << "#include \"" << include_ << util::CamelCaseToUnderScore(GetTypeName()) << ".h\"\n";

  // Address benefits from ad-hoc parsing support in order to detach the type
  // commonly used in the stack from PDL runtime definitions.
  if (name_ == "Address") {
    s << R"(
  namespace bluetooth::packet {
  namespace {
    hci::Address extractAddress(Iterator<true>& it) {
      hci::Address extracted_value{};
      for (size_t i = 0; i < hci::Address::kLength; i++) {
        extracted_value.data()[i] = *it;
        ++it;
      }
      return extracted_value;
    }

    void insertAddress(const hci::Address& value, BitInserter& it) {
      auto* raw_bytes = value.data();
      for (size_t i = 0; i < hci::Address::kLength; i++) {
        it.insert_byte(raw_bytes[i]);
      }
    }
  }
  }
)";
  }
}

void CustomFieldDef::GenUsing(std::ostream& s) const {
  s << "using ::bluetooth::";
  for (const auto& c : include_) {
    switch (c) {
      case '/':
        s << "::";
        break;
      default:
        s << c;
    }
  }
  s << GetTypeName() << ";\n";
}

void CustomFieldDef::GenFixedSizeCustomFieldCheck(std::ostream& s) const {
  // Address benefits from ad-hoc parsing support in order to detach the type
  // commonly used in the stack from PDL runtime definitions.
  if (name_ == "Address") {
    return;
  }

  s << "static_assert(std::is_base_of_v<CustomFieldFixedSizeInterface<" << name_ << ">, " << name_
    << ">, \"";
  s << name_
    << " is not a valid fixed size custom field type. Please see README for more details.\");\n";
  s << "static_assert(CustomFieldFixedSizeInterface<" << name_ << ">::length() * 8 == " << size_
    << ", \"CustomFieldFixedSizeInterface<" << name_
    << ">::length * 8 should match PDL defined size (in bits) " << size_ << "\");\n";
}

void CustomFieldDef::GenCustomFieldCheck(std::ostream& s, bool little_endian) const {
  s << "static_assert(CustomTypeChecker<" << name_ << ", ";
  s << (little_endian ? "" : "!") << "kLittleEndian>::value, \"";
  s << name_ << " is not a valid custom field type. Please see README for more details.\");\n";
}
