// Copyright 2022 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

#include "tink/internal/proto_parameters_serialization.h"

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/internal/serialization.h"
#include "tink/internal/serialization_test_util.h"
#include "tink/internal/tink_proto_structs.h"
#include "tink/rtti.h"
#include "tink/util/test_matchers.h"
#include "proto/test_proto.pb.h"
#include "proto/tink.pb.h"

namespace crypto {
namespace tink {
namespace internal {

class ProtoParametersSerializationTest : public ::testing::Test {
 protected:
  bool Equals(ProtoParametersSerialization serialization,
              ProtoParametersSerialization other) {
    return serialization.EqualsWithPotentialFalseNegatives(other);
  }
};

namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::google::crypto::tink::KeyTemplate;
using ::google::crypto::tink::OutputPrefixType;
using ::google::crypto::tink::TestProto;
using ::google::crypto::tink::internal::OutputPrefixTypeTP;
using ::testing::Eq;
using ::testing::HasSubstr;
using ::testing::IsFalse;
using ::testing::IsNull;
using ::testing::IsTrue;

TEST_F(ProtoParametersSerializationTest, CreateFromIndividualComponents) {
  TestProto test_proto;
  test_proto.set_num(12345);
  absl::StatusOr<ProtoParametersSerialization> serialization =
      ProtoParametersSerialization::Create("type_url", OutputPrefixTypeTP::kRaw,
                                           test_proto.SerializeAsString());
  ASSERT_THAT(serialization.status(), IsOk());

  EXPECT_THAT(serialization->ObjectIdentifier(), "type_url");
  const google::crypto::tink::internal::KeyTemplateTP& key_template =
      serialization->GetKeyTemplate();
  EXPECT_THAT(key_template.type_url(), "type_url");
  EXPECT_THAT(key_template.output_prefix_type(), OutputPrefixTypeTP::kRaw);
  EXPECT_THAT(key_template.value(), test_proto.SerializeAsString());
  TestProto parsed_proto;
  ASSERT_TRUE(parsed_proto.ParseFromString(key_template.value()));
  EXPECT_THAT(parsed_proto.num(), Eq(12345));

  const google::crypto::tink::internal::KeyTemplateTP& proto_key_template =
      serialization->GetKeyTemplate();
  EXPECT_THAT(proto_key_template.type_url(), "type_url");
  EXPECT_THAT(proto_key_template.output_prefix_type(),
              OutputPrefixTypeTP::kRaw);
  EXPECT_THAT(proto_key_template.value(), test_proto.SerializeAsString());
}

TEST_F(ProtoParametersSerializationTest,
       CreateFromIndividualComponentsWithNonPrintableAsciiTypeURLFails) {
  TestProto test_proto;
  test_proto.set_num(12345);
  absl::StatusOr<ProtoParametersSerialization> serialization =
      ProtoParametersSerialization::Create("type_url\x01",
                                           OutputPrefixTypeTP::kRaw,
                                           test_proto.SerializeAsString());

  EXPECT_THAT(
      serialization.status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("Non-printable ASCII character in type URL.")));
}

TEST_F(ProtoParametersSerializationTest, CreateFromKeyTemplate) {
  TestProto test_proto;
  test_proto.set_num(12345);
  KeyTemplate key_template;
  key_template.set_value(test_proto.SerializeAsString());
  key_template.set_output_prefix_type(OutputPrefixType::TINK);
  key_template.set_type_url("type_url");
  absl::StatusOr<ProtoParametersSerialization> serialization =
      ProtoParametersSerialization::Create(key_template);
  ASSERT_THAT(serialization.status(), IsOk());

  EXPECT_THAT(serialization->ObjectIdentifier(), "type_url");
  const google::crypto::tink::internal::KeyTemplateTP& key_template_struct =
      serialization->GetKeyTemplate();
  EXPECT_THAT(key_template_struct.type_url(), "type_url");
  EXPECT_THAT(key_template_struct.output_prefix_type(),
              OutputPrefixTypeTP::kTink);
  EXPECT_THAT(key_template_struct.value(), test_proto.SerializeAsString());
  TestProto parsed_proto;
  ASSERT_TRUE(parsed_proto.ParseFromString(key_template_struct.value()));
  EXPECT_THAT(parsed_proto.num(), Eq(12345));
}

TEST_F(ProtoParametersSerializationTest,
       CreateFromKeyTemplateWithNonPrintableAsciiTypeURLFails) {
  TestProto test_proto;
  test_proto.set_num(12345);
  KeyTemplate key_template;
  key_template.set_value(test_proto.SerializeAsString());
  key_template.set_output_prefix_type(OutputPrefixType::TINK);
  key_template.set_type_url("type_url\x01");
  absl::StatusOr<ProtoParametersSerialization> serialization =
      ProtoParametersSerialization::Create(key_template);

  EXPECT_THAT(
      serialization.status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("Non-printable ASCII character in type URL.")));
}

TEST_F(ProtoParametersSerializationTest, CreateFromKeyTemplateTP) {
  TestProto test_proto;
  test_proto.set_num(12345);
  google::crypto::tink::internal::KeyTemplateTP proto_key_template;
  proto_key_template.set_value(test_proto.SerializeAsString());
  proto_key_template.set_output_prefix_type(OutputPrefixTypeTP::kTink);
  proto_key_template.set_type_url("type_url");
  absl::StatusOr<ProtoParametersSerialization> serialization =
      ProtoParametersSerialization::Create(proto_key_template);
  ASSERT_THAT(serialization.status(), IsOk());

  const google::crypto::tink::internal::KeyTemplateTP& key_template =
      serialization->GetKeyTemplate();
  EXPECT_THAT(key_template.type_url(), "type_url");
  EXPECT_THAT(key_template.output_prefix_type(), OutputPrefixTypeTP::kTink);
  EXPECT_THAT(key_template.value(), test_proto.SerializeAsString());
  TestProto parsed_proto;
  ASSERT_TRUE(parsed_proto.ParseFromString(key_template.value()));
  EXPECT_THAT(parsed_proto.num(), Eq(12345));
}

TEST_F(ProtoParametersSerializationTest,
       CreateFromKeyTemplateTPWithNonPrintableAsciiTypeURLFails) {
  TestProto test_proto;
  test_proto.set_num(12345);
  google::crypto::tink::internal::KeyTemplateTP proto_key_template;
  proto_key_template.set_value(test_proto.SerializeAsString());
  proto_key_template.set_output_prefix_type(OutputPrefixTypeTP::kTink);
  proto_key_template.set_type_url("type_url\x01");
  absl::StatusOr<ProtoParametersSerialization> serialization =
      ProtoParametersSerialization::Create(proto_key_template);

  EXPECT_THAT(
      serialization.status(),
      StatusIs(absl::StatusCode::kInvalidArgument,
               HasSubstr("Non-printable ASCII character in type URL.")));
}

TEST_F(ProtoParametersSerializationTest, GetKeyTemplate) {
  TestProto test_proto;
  test_proto.set_num(12345);
  KeyTemplate key_template;
  key_template.set_value(test_proto.SerializeAsString());
  key_template.set_output_prefix_type(OutputPrefixType::TINK);
  key_template.set_type_url("type_url");
  absl::StatusOr<ProtoParametersSerialization> serialization =
      ProtoParametersSerialization::Create(key_template);
  ASSERT_THAT(serialization.status(), IsOk());

  const google::crypto::tink::internal::KeyTemplateTP& key_template_struct =
      serialization->GetKeyTemplate();
  EXPECT_THAT(key_template_struct.type_url(), "type_url");
  EXPECT_THAT(key_template_struct.output_prefix_type(),
              OutputPrefixTypeTP::kTink);
  EXPECT_THAT(key_template_struct.value(), test_proto.SerializeAsString());
  TestProto parsed_proto;
  ASSERT_TRUE(parsed_proto.ParseFromString(key_template_struct.value()));
  EXPECT_THAT(parsed_proto.num(), Eq(12345));
}

TEST_F(ProtoParametersSerializationTest, Equals) {
  TestProto test_proto;
  test_proto.set_num(12345);

  absl::StatusOr<ProtoParametersSerialization> serialization =
      ProtoParametersSerialization::Create("type_url", OutputPrefixTypeTP::kRaw,
                                           test_proto.SerializeAsString());
  ASSERT_THAT(serialization.status(), IsOk());

  absl::StatusOr<ProtoParametersSerialization> other_serialization =
      ProtoParametersSerialization::Create("type_url", OutputPrefixTypeTP::kRaw,
                                           test_proto.SerializeAsString());
  ASSERT_THAT(other_serialization.status(), IsOk());

  EXPECT_THAT(Equals(*serialization, *other_serialization), IsTrue());
}

TEST_F(ProtoParametersSerializationTest, TypeUrlNotEqual) {
  TestProto test_proto;
  test_proto.set_num(12345);

  absl::StatusOr<ProtoParametersSerialization> serialization =
      ProtoParametersSerialization::Create("type_url", OutputPrefixTypeTP::kRaw,
                                           test_proto.SerializeAsString());
  ASSERT_THAT(serialization.status(), IsOk());

  absl::StatusOr<ProtoParametersSerialization> other_serialization =
      ProtoParametersSerialization::Create("other_url",
                                           OutputPrefixTypeTP::kRaw,
                                           test_proto.SerializeAsString());
  ASSERT_THAT(other_serialization.status(), IsOk());

  EXPECT_THAT(Equals(*serialization, *other_serialization), IsFalse());
}

TEST_F(ProtoParametersSerializationTest, OutputPrefixTypeNotEqual) {
  TestProto test_proto;
  test_proto.set_num(12345);

  absl::StatusOr<ProtoParametersSerialization> serialization =
      ProtoParametersSerialization::Create("type_url", OutputPrefixTypeTP::kRaw,
                                           test_proto.SerializeAsString());
  ASSERT_THAT(serialization.status(), IsOk());

  absl::StatusOr<ProtoParametersSerialization> other_serialization =
      ProtoParametersSerialization::Create("type_url",
                                           OutputPrefixTypeTP::kTink,
                                           test_proto.SerializeAsString());
  ASSERT_THAT(other_serialization.status(), IsOk());

  EXPECT_THAT(Equals(*serialization, *other_serialization), IsFalse());
}

TEST_F(ProtoParametersSerializationTest, DifferentValueNotEqual) {
  TestProto test_proto;
  test_proto.set_num(12345);
  TestProto other_proto;
  other_proto.set_num(67890);

  absl::StatusOr<ProtoParametersSerialization> serialization =
      ProtoParametersSerialization::Create("type_url", OutputPrefixTypeTP::kRaw,
                                           test_proto.SerializeAsString());
  ASSERT_THAT(serialization.status(), IsOk());

  absl::StatusOr<ProtoParametersSerialization> other_serialization =
      ProtoParametersSerialization::Create("type_url", OutputPrefixTypeTP::kRaw,
                                           other_proto.SerializeAsString());
  ASSERT_THAT(other_serialization.status(), IsOk());

  EXPECT_THAT(Equals(*serialization, *other_serialization), IsFalse());
}

TEST_F(ProtoParametersSerializationTest, DynamicCastAndTypeIndex) {
  TestProto test_proto;
  test_proto.set_num(12345);
  absl::StatusOr<ProtoParametersSerialization> serialization =
      ProtoParametersSerialization::Create("type_url", OutputPrefixTypeTP::kRaw,
                                           test_proto.SerializeAsString());
  ASSERT_THAT(serialization.status(), IsOk());

  const Serialization* base = &*serialization;
  EXPECT_THAT(GetTypeIndex(*base),
              Eq(GetStaticTypeIndex<ProtoParametersSerialization>()));
  EXPECT_THAT(DynamicCast<const Serialization*>(base), Eq(&*serialization));
  EXPECT_THAT(DynamicCast<const ProtoParametersSerialization*>(base),
              Eq(&*serialization));
  EXPECT_THAT(DynamicCast<const NoIdSerialization*>(base), IsNull());
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
