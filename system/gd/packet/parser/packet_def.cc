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

#include "packet_def.h"

#include <format>
#include <iomanip>
#include <list>
#include <set>

#include "fields/all_fields.h"
#include "packet_dependency.h"
#include "util.h"

PacketDef::PacketDef(std::string name, FieldList fields) : ParentDef(name, fields, nullptr) {}
PacketDef::PacketDef(std::string name, FieldList fields, PacketDef* parent)
    : ParentDef(name, fields, parent) {}

PacketField* PacketDef::GetNewField(const std::string&, ParseLocation) const {
  return nullptr;  // Packets can't be fields
}

void PacketDef::GenParserDefinition(std::ostream& s, bool generate_fuzzing,
                                    bool generate_tests) const {
  s << "class " << name_ << "View";
  if (parent_ != nullptr) {
    s << " : public " << parent_->name_ << "View {\n";
  } else {
    s << " : public PacketView<" << (is_little_endian_ ? "" : "!") << "kLittleEndian> {\n";
  }
  s << " public:\n";

  // Specialize function
  if (parent_ != nullptr) {
    // Create
    s << std::format(R"(
      static {}View Create({}View parent) {{
        return {}View(std::move(parent));
      }})",
                     name_, parent_->name_, name_);
    // CreateOptional
    s << std::format(R"(
      static std::optional<{}View> CreateOptional({}View parent) {{
        auto view = {}View(std::move(parent));
        return view.IsValid() ? std::optional<{}View>(view) : std::nullopt;
      }})",
                     name_, parent_->name_, name_, name_);
  } else {
    s << std::format(R"(
      static {}View Create(PacketView<{}> packet) {{
        return {}View(std::move(packet));
      }})",
                     name_, is_little_endian_ ? "kLittleEndian" : "!kLittleEndian", name_);
    // CreateOptional
    s << std::format(R"(
      static std::optional<{}View> CreateOptional(PacketView<{}> packet) {{
        auto view = {}View(std::move(packet));
        return view.IsValid() ? std::optional<{}View>(view) : std::nullopt;
      }})",
                     name_, is_little_endian_ ? "kLittleEndian" : "!kLittleEndian", name_, name_);
  }

  if (generate_fuzzing || generate_tests) {
    GenTestingParserFromBytes(s);
  }

  std::set<std::string> fixed_types = {
          FixedScalarField::kFieldType,
          FixedEnumField::kFieldType,
  };

  // Print all of the public fields which are all the fields minus the fixed fields.
  const auto& public_fields = fields_.GetFieldsWithoutTypes(fixed_types);
  bool has_fixed_fields = public_fields.size() != fields_.size();
  for (const auto& field : public_fields) {
    GenParserFieldGetter(s, field);
    s << "\n";
  }
  GenValidator(s);
  s << "\n";

  s << " public:\n";
  GenParserToString(s);
  s << "\n";

  s << " protected:\n";
  // Constructor from a View
  if (parent_ != nullptr) {
    s << "explicit " << name_ << "View(" << parent_->name_ << "View parent)";
    s << " : " << parent_->name_ << "View(std::move(parent)) { was_validated_ = false; }";
  } else {
    s << "explicit " << name_ << "View(PacketView<" << (is_little_endian_ ? "" : "!")
      << "kLittleEndian> packet) ";
    s << " : PacketView<" << (is_little_endian_ ? "" : "!")
      << "kLittleEndian>(packet) { was_validated_ = false;}";
  }

  // Print the private fields which are the fixed fields.
  if (has_fixed_fields) {
    const auto& private_fields = fields_.GetFieldsWithTypes(fixed_types);
    s << " private:\n";
    for (const auto& field : private_fields) {
      GenParserFieldGetter(s, field);
      s << "\n";
    }
  }
  s << "};\n";
}

void PacketDef::GenTestingParserFromBytes(std::ostream& s) const {
  s << "\n#if defined(PACKET_FUZZ_TESTING) || defined(PACKET_TESTING) || defined(FUZZ_TARGET)\n";

  s << "static " << name_ << "View FromBytes(std::vector<uint8_t> bytes) {\n";
  s << "auto vec = std::make_shared<std::vector<uint8_t>>(bytes);\n";
  s << "return " << name_ << "View::Create(";
  auto ancestor_ptr = parent_;
  size_t parent_parens = 0;
  while (ancestor_ptr != nullptr) {
    s << ancestor_ptr->name_ << "View::Create(";
    parent_parens++;
    ancestor_ptr = ancestor_ptr->parent_;
  }
  s << "PacketView<" << (is_little_endian_ ? "" : "!") << "kLittleEndian>(vec)";
  for (size_t i = 0; i < parent_parens; i++) {
    s << ")";
  }
  s << ");\n";
  s << "}";

  s << "\n#endif\n";
}

void PacketDef::GenParserFieldGetter(std::ostream& s, const PacketField* field) const {
  // Start field offset
  auto start_field_offset = GetOffsetForField(field->GetName(), false);
  auto end_field_offset = GetOffsetForField(field->GetName(), true);

  if (start_field_offset.empty() && end_field_offset.empty()) {
    ERROR(field) << "Field location for " << field->GetName() << " is ambiguous, "
                 << "no method exists to determine field location from begin() or end().\n";
  }

  field->GenGetter(s, start_field_offset, end_field_offset);
}

TypeDef::Type PacketDef::GetDefinitionType() const { return TypeDef::Type::PACKET; }

void PacketDef::GenValidator(std::ostream& s) const {
  // Get the static offset for all of our fields.
  int bits_size = 0;
  for (const auto& field : fields_) {
    if (field->GetFieldType() != PaddingField::kFieldType) {
      bits_size += field->GetSize().bits();
    }
  }

  // Generate the public validator IsValid().
  // The method only needs to be generated for the top most class.
  if (parent_ == nullptr) {
    s << "bool IsValid() const {\n" << std::endl;
    s << "  if (was_validated_) {\n" << std::endl;
    s << "    return true;\n" << std::endl;
    s << "  } else {\n" << std::endl;
    s << "    was_validated_ = true;\n" << std::endl;
    s << "    return (was_validated_ = Validate());\n" << std::endl;
    s << "  }" << std::endl;
    s << "}" << std::endl;
  }

  // Generate the private validator Validate().
  // The method is overridden by all child classes.
  s << "protected:\n" << std::endl;
  if (parent_ == nullptr) {
    s << "virtual bool Validate() const {\n" << std::endl;
  } else {
    s << "bool Validate() const override {\n" << std::endl;
    s << "  if (!" << parent_->name_ << "View::Validate()) {\n" << std::endl;
    s << "    return false;\n" << std::endl;
    s << "  }" << std::endl;
  }

  // Offset by the parents known size. We know that any dynamic fields can
  // already be called since the parent must have already been validated by
  // this point.
  auto parent_size = Size(0);
  if (parent_ != nullptr) {
    parent_size = parent_->GetSize(true);
  }

  s << "auto it = begin() + (" << parent_size << ") / 8;\n";

  // Check if you can extract the static fields.
  // At this point you know you can use the size getters without crashing
  // as long as they follow the instruction that size fields cant come before
  // their corrisponding variable length field.
  s << "it += " << ((bits_size + 7) / 8) << " /* Total size of the fixed fields */;\n";
  s << "if (it > end()) return false;\n";

  // For any variable length fields, use their size check.
  for (const auto& field : fields_) {
    auto field_size = field->GetSize();
    // Fixed size fields have already been handled.
    if (!field_size.has_dynamic()) {
      continue;
    }

    // Custom fields with dynamic size must have the offset for the field passed in as well
    // as the end iterator so that they may ensure that they don't try to read past the end.
    // Custom fields with fixed sizes will be handled in the static offset checking.
    if (field->GetFieldType() == CustomField::kFieldType) {
      // Check if we can determine offset from begin(), otherwise error because by this point,
      // the size of the custom field is unknown and can't be subtracted from end() to get the
      // offset.
      auto offset = GetOffsetForField(field->GetName(), false);
      if (offset.empty()) {
        ERROR(field) << "Custom Field offset can not be determined from begin().";
      }

      if (offset.bits() % 8 != 0) {
        ERROR(field) << "Custom fields must be byte aligned.";
      }

      // Custom fields are special as their size field takes an argument.
      const auto& custom_size_var = field->GetName() + "_size";
      s << "const auto& " << custom_size_var << " = " << field_size.dynamic_string();
      s << "(begin() + (" << offset << ") / 8);\n";

      s << "if (!" << custom_size_var << ".has_value()) { return false; }";
      s << "it += *" << custom_size_var << ";\n";
      s << "if (it > end()) return false;\n";
      continue;
    } else {
      s << "it += (" << field_size.dynamic_string() << ") / 8;\n";
      s << "if (it > end()) return false;\n";
      if (field->GetFieldType() == PayloadField::kFieldType ||
          field->GetFieldType() == BodyField::kFieldType) {
        s << "truncate_length(static_cast<size_t>(it - begin()));\n";
      }
    }
  }

  // Validate constraints after validating the size
  if (parent_constraints_.size() > 0 && parent_ == nullptr) {
    ERROR() << "Can't have a constraint on a NULL parent";
  }

  for (const auto& constraint : parent_constraints_) {
    s << "if (Get" << util::UnderscoreToCamelCase(constraint.first) << "() != ";
    const auto& field = parent_->GetParamList().GetField(constraint.first);
    if (field->GetFieldType() == ScalarField::kFieldType) {
      s << std::get<int64_t>(constraint.second);
    } else {
      s << std::get<std::string>(constraint.second);
    }
    s << ") return false;\n";
  }

  // Validate the packets fields last
  for (const auto& field : fields_) {
    field->GenValidator(s);
    s << "\n";
  }

  s << "return true;\n";
  s << "}\n";
  if (parent_ == nullptr) {
    s << "mutable bool was_validated_{false};\n";
  }
}

void PacketDef::GenParserToString(std::ostream& s) const {
  s << "virtual std::string ToString() const " << (parent_ != nullptr ? " override" : "") << " {\n";
  s << "std::stringstream ss;\n";
  s << "ss << std::showbase << std::hex << \"" << name_ << " { \";\n";

  if (fields_.size() > 0) {
    s << "ss << \"\" ";
    bool firstfield = true;
    for (const auto& field : fields_) {
      if (field->GetFieldType() == ReservedField::kFieldType ||
          field->GetFieldType() == FixedScalarField::kFieldType) {
        continue;
      }

      s << (firstfield ? " << \"" : " << \", ") << field->GetName() << " = \" << ";

      field->GenStringRepresentation(s, field->GetGetterFunctionName() + "()");

      if (firstfield) {
        firstfield = false;
      }
    }
    s << ";\n";
  }

  s << "ss << \" }\";\n";
  s << "return ss.str();\n";
  s << "}\n";
}

void PacketDef::GenBuilderDefinition(std::ostream& s, bool generate_fuzzing,
                                     bool generate_tests) const {
  s << "class " << name_ << "Builder";
  if (parent_ != nullptr) {
    s << " : public " << parent_->name_ << "Builder";
  } else {
    if (is_little_endian_) {
      s << " : public PacketBuilder<kLittleEndian>";
    } else {
      s << " : public PacketBuilder<!kLittleEndian>";
    }
  }
  s << " {\n";
  s << " public:\n";
  s << "  virtual ~" << name_ << "Builder() = default;\n";

  if (!fields_.HasBody()) {
    GenBuilderCreate(s);
    s << "\n";

    if (generate_fuzzing || generate_tests) {
      GenTestingFromView(s);
      s << "\n";
    }
  }

  GenSerialize(s);
  s << "\n";

  GenSize(s);
  s << "\n";

  s << " protected:\n";
  GenBuilderConstructor(s);
  s << "\n";

  GenBuilderParameterChecker(s);
  s << "\n";

  GenMembers(s);
  s << "};\n";

  if (generate_tests) {
    GenTestDefine(s);
    s << "\n";
  }

  if (generate_fuzzing || generate_tests) {
    GenReflectTestDefine(s);
    s << "\n";
  }

  if (generate_fuzzing) {
    GenFuzzTestDefine(s);
    s << "\n";
  }
}

void PacketDef::GenTestingFromView(std::ostream& s) const {
  s << "#if defined(PACKET_FUZZ_TESTING) || defined(PACKET_TESTING) || defined(FUZZ_TARGET)\n";

  s << "static std::unique_ptr<" << name_ << "Builder> FromView(" << name_ << "View view) {\n";
  s << "if (!view.IsValid()) return nullptr;\n";
  s << "return " << name_ << "Builder::Create(";
  FieldList params = GetParamList().GetFieldsWithoutTypes({
          BodyField::kFieldType,
  });
  for (std::size_t i = 0; i < params.size(); i++) {
    params[i]->GenBuilderParameterFromView(s);
    if (i != params.size() - 1) {
      s << ", ";
    }
  }
  s << ");\n";
  s << "}";

  s << "\n#endif\n";
}

void PacketDef::GenTestDefine(std::ostream& s) const {
  s << "#ifdef PACKET_TESTING\n";
  s << "#define DEFINE_AND_INSTANTIATE_" << name_ << "ReflectionTest(...) \\\n";
  s << "  class " << name_
    << "ReflectionTest : public testing::TestWithParam<std::vector<uint8_t>> { \\\n";
  s << "   public: \\\n";
  s << "    void CompareBytes(std::vector<uint8_t> captured_packet) { \\\n";
  s << "      " << name_ << "View view = " << name_ << "View::FromBytes(captured_packet); \\\n";
  s << "      if (!view.IsValid()) { \\\n";
  s << "        log::info(\"Invalid Packet Bytes (size = {})\", view.size()); \\\n";
  s << "        for (size_t i = 0; i < view.size(); i++) { \\\n";
  s << "          log::info(\"{:5}:{:02x}\", i, *(view.begin() + i)); \\\n";
  s << "        } \\\n";
  s << "      } \\\n";
  s << "      ASSERT_TRUE(view.IsValid()); \\\n";
  s << "      auto packet = " << name_ << "Builder::FromView(view); \\\n";
  s << "      std::shared_ptr<std::vector<uint8_t>> packet_bytes = "
       "std::make_shared<std::vector<uint8_t>>(); \\\n";
  s << "      packet_bytes->reserve(packet->size()); \\\n";
  s << "      BitInserter it(*packet_bytes); \\\n";
  s << "      packet->Serialize(it); \\\n";
  s << "      ASSERT_EQ(*packet_bytes, captured_packet); \\\n";
  s << "    } \\\n";
  s << "  }; \\\n";
  s << "  TEST_P(" << name_ << "ReflectionTest, generatedReflectionTest) { \\\n";
  s << "    CompareBytes(GetParam()); \\\n";
  s << "  } \\\n";
  s << "  INSTANTIATE_TEST_SUITE_P(" << name_ << "_reflection, ";
  s << name_ << "ReflectionTest, testing::Values(__VA_ARGS__))\n\n";
  int i = 0;
  for (const auto& bytes : test_cases_) {
    s << "uint8_t " << name_ << "_test_bytes_" << i << "[] = \"" << bytes << "\";\n";
    s << "std::vector<uint8_t> " << name_ << "_test_vec_" << i << "(";
    s << name_ << "_test_bytes_" << i << ",";
    s << name_ << "_test_bytes_" << i << " + sizeof(";
    s << name_ << "_test_bytes_" << i << ") - 1);\n";
    i++;
  }
  if (!test_cases_.empty()) {
    i = 0;
    s << "\nDEFINE_AND_INSTANTIATE_" << name_ << "ReflectionTest(";
    for (auto bytes : test_cases_) {
      if (i > 0) {
        s << ",";
      }
      s << name_ << "_test_vec_" << i++;
    }
    s << ");";
  }
  s << "\n#endif";
}

void PacketDef::GenReflectTestDefine(std::ostream& s) const {
  s << "#if defined(PACKET_FUZZ_TESTING) || defined(PACKET_TESTING)\n";
  s << "#define DEFINE_" << name_ << "ReflectionFuzzTest() \\\n";
  s << "  void Run" << name_ << "ReflectionFuzzTest(const uint8_t* data, size_t size) { \\\n";
  s << "    auto vec = std::vector<uint8_t>(data, data + size); \\\n";
  s << name_ << "View view = " << name_ << "View::FromBytes(vec); \\\n";
  s << "    if (!view.IsValid()) { return; }";
  s << "    auto packet = " << name_ << "Builder::FromView(view); \\\n";
  s << "    std::shared_ptr<std::vector<uint8_t>> packet_bytes = "
       "    std::make_shared<std::vector<uint8_t>>(); \\\n";
  s << "    packet_bytes->reserve(packet->size()); \\\n";
  s << "    BitInserter it(*packet_bytes); \\\n";
  s << "    packet->Serialize(it); \\\n";
  s << "  }";
  s << "\n#endif\n";
}

void PacketDef::GenFuzzTestDefine(std::ostream& s) const {
  s << "#ifdef PACKET_FUZZ_TESTING\n";
  s << "#define DEFINE_AND_REGISTER_" << name_ << "ReflectionFuzzTest(REGISTRY) \\\n";
  s << "  DEFINE_" << name_ << "ReflectionFuzzTest(); \\\n";
  s << "  class " << name_ << "ReflectionFuzzTestRegistrant { \\\n";
  s << "  public: \\\n";
  s << "    explicit " << name_
    << "ReflectionFuzzTestRegistrant(std::vector<void(*)(const uint8_t*, size_t)>& "
       "fuzz_test_registry) { \\\n";
  s << "      fuzz_test_registry.push_back(Run" << name_ << "ReflectionFuzzTest); \\\n";
  s << "    } \\\n";
  s << "  }; \\\n";
  s << "  " << name_ << "ReflectionFuzzTestRegistrant " << name_
    << "_reflection_fuzz_test_registrant(REGISTRY);";
  s << "\n#endif";
}

FieldList PacketDef::GetParametersToValidate() const {
  FieldList params_to_validate;
  for (const auto& field : GetParamList()) {
    if (field->HasParameterValidator()) {
      params_to_validate.AppendField(field);
    }
  }
  return params_to_validate;
}

void PacketDef::GenBuilderCreate(std::ostream& s) const {
  s << "static std::unique_ptr<" << name_ << "Builder> Create(";

  auto params = GetParamList();
  for (std::size_t i = 0; i < params.size(); i++) {
    params[i]->GenBuilderParameter(s);
    if (i != params.size() - 1) {
      s << ", ";
    }
  }
  s << ") {\n";

  // Call the constructor
  s << "auto builder = std::unique_ptr<" << name_ << "Builder>(new " << name_ << "Builder(";

  params = params.GetFieldsWithoutTypes({
          PayloadField::kFieldType,
          BodyField::kFieldType,
  });
  // Add the parameters.
  for (std::size_t i = 0; i < params.size(); i++) {
    if (params[i]->BuilderParameterMustBeMoved()) {
      s << "std::move(" << params[i]->GetName() << ")";
    } else {
      s << params[i]->GetName();
    }
    if (i != params.size() - 1) {
      s << ", ";
    }
  }

  s << "));\n";
  if (fields_.HasPayload()) {
    s << "builder->payload_ = std::move(payload);\n";
  }
  s << "return builder;\n";
  s << "}\n";
}

void PacketDef::GenBuilderParameterChecker(std::ostream& s) const {
  FieldList params_to_validate = GetParametersToValidate();

  // Skip writing this function if there is nothing to validate.
  if (params_to_validate.size() == 0) {
    return;
  }

  // Generate function arguments.
  s << "void CheckParameterValues(";
  for (std::size_t i = 0; i < params_to_validate.size(); i++) {
    params_to_validate[i]->GenBuilderParameter(s);
    if (i != params_to_validate.size() - 1) {
      s << ", ";
    }
  }
  s << ") {\n";

  // Check the parameters.
  for (const auto& field : params_to_validate) {
    field->GenParameterValidator(s);
  }
  s << "}\n";
}

void PacketDef::GenBuilderConstructor(std::ostream& s) const {
  s << "explicit " << name_ << "Builder(";

  // Generate the constructor parameters.
  auto params = GetParamList().GetFieldsWithoutTypes({
          PayloadField::kFieldType,
          BodyField::kFieldType,
  });
  for (std::size_t i = 0; i < params.size(); i++) {
    params[i]->GenBuilderParameter(s);
    if (i != params.size() - 1) {
      s << ", ";
    }
  }
  if (params.size() > 0 || parent_constraints_.size() > 0) {
    s << ") :\n";
  } else {
    s << ")";
  }

  // Get the list of parent params to call the parent constructor with.
  FieldList parent_params;
  if (parent_ != nullptr) {
    // Pass parameters to the parent constructor
    s << parent_->name_ << "Builder(";
    parent_params = parent_->GetParamList().GetFieldsWithoutTypes({
            PayloadField::kFieldType,
            BodyField::kFieldType,
    });

    // Go through all the fields and replace constrained fields with fixed values
    // when calling the parent constructor.
    for (std::size_t i = 0; i < parent_params.size(); i++) {
      const auto& field = parent_params[i];
      const auto& constraint = parent_constraints_.find(field->GetName());
      if (constraint != parent_constraints_.end()) {
        if (field->GetFieldType() == ScalarField::kFieldType) {
          s << std::get<int64_t>(constraint->second);
        } else if (field->GetFieldType() == EnumField::kFieldType) {
          s << std::get<std::string>(constraint->second);
        } else {
          ERROR(field) << "Constraints on non enum/scalar fields should be impossible.";
        }

        s << "/* " << field->GetName() << "_ */";
      } else {
        s << field->GetName();
      }

      if (i != parent_params.size() - 1) {
        s << ", ";
      }
    }
    s << ") ";
  }

  // Build a list of parameters that excludes all parent parameters.
  FieldList saved_params;
  for (const auto& field : params) {
    if (parent_params.GetField(field->GetName()) == nullptr) {
      saved_params.AppendField(field);
    }
  }
  if (parent_ != nullptr && saved_params.size() > 0) {
    s << ",";
  }
  for (std::size_t i = 0; i < saved_params.size(); i++) {
    const auto& saved_param_name = saved_params[i]->GetName();
    if (saved_params[i]->BuilderParameterMustBeMoved()) {
      s << saved_param_name << "_(std::move(" << saved_param_name << "))";
    } else {
      s << saved_param_name << "_(" << saved_param_name << ")";
    }
    if (i != saved_params.size() - 1) {
      s << ",";
    }
  }
  s << " {\n";

  FieldList params_to_validate = GetParametersToValidate();

  if (params_to_validate.size() > 0) {
    s << "CheckParameterValues(";
    for (std::size_t i = 0; i < params_to_validate.size(); i++) {
      s << params_to_validate[i]->GetName() << "_";
      if (i != params_to_validate.size() - 1) {
        s << ", ";
      }
    }
    s << ");\n";
  }

  s << "}\n";
}
