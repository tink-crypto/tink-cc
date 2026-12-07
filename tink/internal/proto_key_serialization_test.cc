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

#include "tink/internal/proto_key_serialization.h"

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/types/optional.h"
#include "tink/insecure_secret_key_access.h"
#include "tink/internal/serialization.h"
#include "tink/internal/serialization_test_util.h"
#include "tink/restricted_data.h"
#include "tink/rtti.h"
#include "tink/util/test_matchers.h"
#include "proto/tink.tinkpb.h"

namespace crypto {
namespace tink {
namespace internal {

class ProtoKeySerializationTest : public ::testing::Test {
 protected:
  bool Equals(ProtoKeySerialization serialization,
              ProtoKeySerialization other) {
    return serialization.EqualsWithPotentialFalseNegatives(other);
  }
};

namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::google::crypto::tink::internal::OutputPrefixTypeTP;
using ::testing::Eq;
using ::testing::IsFalse;
using ::testing::IsNull;
using ::testing::IsTrue;

using KeyMaterialTypeTP =
    ::google::crypto::tink::internal::KeyDataTP::KeyMaterialTypeTP;

TEST_F(ProtoKeySerializationTest, CreateWithIdRequirement) {
  RestrictedData serialized_key =
      RestrictedData("serialized_key", InsecureSecretKeyAccess::Get());
  absl::StatusOr<ProtoKeySerialization> serialization =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kTink,
                                    /*id_requirement=*/12345);
  ASSERT_THAT(serialization.status(), IsOk());

  EXPECT_THAT(serialization->TypeUrl(), Eq("type_url"));
  EXPECT_THAT(serialization->SerializedKeyProto(), Eq(serialized_key));
  EXPECT_THAT(serialization->GetKeyMaterialTypeTP(),
              Eq(KeyMaterialTypeTP::kSymmetric));
  EXPECT_THAT(serialization->GetOutputPrefixTypeTP(),
              Eq(OutputPrefixTypeTP::kTink));
  EXPECT_THAT(serialization->IdRequirement(), Eq(12345));
  EXPECT_THAT(serialization->ObjectIdentifier(), Eq("type_url"));
}

TEST_F(ProtoKeySerializationTest, CreateWithoutIdRequirement) {
  RestrictedData serialized_key =
      RestrictedData("serialized_key", InsecureSecretKeyAccess::Get());
  absl::StatusOr<ProtoKeySerialization> serialization =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kRaw,
                                    /*id_requirement=*/std::nullopt);
  ASSERT_THAT(serialization.status(), IsOk());

  EXPECT_THAT(serialization->TypeUrl(), Eq("type_url"));
  EXPECT_THAT(serialization->SerializedKeyProto(), Eq(serialized_key));
  EXPECT_THAT(serialization->GetKeyMaterialTypeTP(),
              Eq(KeyMaterialTypeTP::kSymmetric));
  EXPECT_THAT(serialization->GetOutputPrefixTypeTP(),
              Eq(OutputPrefixTypeTP::kRaw));
  EXPECT_THAT(serialization->IdRequirement(), Eq(std::nullopt));
  EXPECT_THAT(serialization->ObjectIdentifier(), Eq("type_url"));
}

TEST_F(ProtoKeySerializationTest, OutputPrefixIncompatibleWithIdRequirement) {
  RestrictedData serialized_key =
      RestrictedData("serialized_key", InsecureSecretKeyAccess::Get());
  absl::StatusOr<ProtoKeySerialization> tink_without_id =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kTink,
                                    /*id_requirement=*/std::nullopt);
  ASSERT_THAT(tink_without_id.status(),
              StatusIs(absl::StatusCode::kInvalidArgument));

  absl::StatusOr<ProtoKeySerialization> raw_with_id =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kRaw,
                                    /*id_requirement=*/12345);
  ASSERT_THAT(raw_with_id.status(),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST_F(ProtoKeySerializationTest, Equals) {
  RestrictedData serialized_key =
      RestrictedData("serialized_key", InsecureSecretKeyAccess::Get());
  absl::StatusOr<ProtoKeySerialization> serialization =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kTink,
                                    /*id_requirement=*/12345);
  ASSERT_THAT(serialization.status(), IsOk());

  absl::StatusOr<ProtoKeySerialization> other_serialization =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kTink,
                                    /*id_requirement=*/12345);
  ASSERT_THAT(other_serialization.status(), IsOk());

  EXPECT_THAT(Equals(*serialization, *other_serialization), IsTrue());
}

TEST_F(ProtoKeySerializationTest, TypeUrlAndObjectIdentifierNotEqual) {
  RestrictedData serialized_key =
      RestrictedData("serialized_key", InsecureSecretKeyAccess::Get());
  absl::StatusOr<ProtoKeySerialization> serialization =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kTink,
                                    /*id_requirement=*/12345);
  ASSERT_THAT(serialization.status(), IsOk());

  absl::StatusOr<ProtoKeySerialization> other_serialization =
      ProtoKeySerialization::Create("different_url", serialized_key,
                                    KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kTink,
                                    /*id_requirement=*/12345);
  ASSERT_THAT(other_serialization.status(), IsOk());

  EXPECT_THAT(Equals(*serialization, *other_serialization), IsFalse());
}

TEST_F(ProtoKeySerializationTest, SerializedKeyNotEqual) {
  absl::StatusOr<ProtoKeySerialization> serialization =
      ProtoKeySerialization::Create(
          "type_url",
          RestrictedData("serialized_key", InsecureSecretKeyAccess::Get()),
          KeyMaterialTypeTP::kSymmetric, OutputPrefixTypeTP::kTink,
          /*id_requirement=*/12345);
  ASSERT_THAT(serialization.status(), IsOk());

  absl::StatusOr<ProtoKeySerialization> other_serialization =
      ProtoKeySerialization::Create(
          "type_url",
          RestrictedData("different_key", InsecureSecretKeyAccess::Get()),
          KeyMaterialTypeTP::kSymmetric, OutputPrefixTypeTP::kTink,
          /*id_requirement=*/12345);
  ASSERT_THAT(other_serialization.status(), IsOk());

  EXPECT_THAT(Equals(*serialization, *other_serialization), IsFalse());
}

TEST_F(ProtoKeySerializationTest, KeyMaterialTypeNotEqual) {
  RestrictedData serialized_key =
      RestrictedData("serialized_key", InsecureSecretKeyAccess::Get());
  absl::StatusOr<ProtoKeySerialization> serialization =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kTink,
                                    /*id_requirement=*/12345);
  ASSERT_THAT(serialization.status(), IsOk());

  absl::StatusOr<ProtoKeySerialization> other_serialization =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyMaterialTypeTP::kRemote,
                                    OutputPrefixTypeTP::kTink,
                                    /*id_requirement=*/12345);
  ASSERT_THAT(other_serialization.status(), IsOk());

  EXPECT_THAT(Equals(*serialization, *other_serialization), IsFalse());
}

TEST_F(ProtoKeySerializationTest, OutputPrefixTypeNotEqual) {
  RestrictedData serialized_key =
      RestrictedData("serialized_key", InsecureSecretKeyAccess::Get());
  absl::StatusOr<ProtoKeySerialization> serialization =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kTink,
                                    /*id_requirement=*/12345);
  ASSERT_THAT(serialization.status(), IsOk());

  absl::StatusOr<ProtoKeySerialization> other_serialization =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kCrunchy,
                                    /*id_requirement=*/12345);
  ASSERT_THAT(other_serialization.status(), IsOk());

  EXPECT_THAT(Equals(*serialization, *other_serialization), IsFalse());
}

TEST_F(ProtoKeySerializationTest, IdRequirementNotEqual) {
  RestrictedData serialized_key =
      RestrictedData("serialized_key", InsecureSecretKeyAccess::Get());
  absl::StatusOr<ProtoKeySerialization> serialization =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kTink,
                                    /*id_requirement=*/12345);
  ASSERT_THAT(serialization.status(), IsOk());

  absl::StatusOr<ProtoKeySerialization> other_serialization =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kTink,
                                    /*id_requirement=*/6789);
  ASSERT_THAT(other_serialization.status(), IsOk());

  EXPECT_THAT(Equals(*serialization, *other_serialization), IsFalse());
}

TEST_F(ProtoKeySerializationTest, AssignSecretToStringView) {
  RestrictedData serialized_key =
      RestrictedData("secret", InsecureSecretKeyAccess::Get());
  absl::StatusOr<ProtoKeySerialization> serialization =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kTink,
                                    /*id_requirement=*/12345);
  ASSERT_THAT(serialization.status(), IsOk());
  ASSERT_THAT(serialization->SerializedKeyProto(), Eq(serialized_key));
  ASSERT_THAT(serialization->SerializedKeyProto().GetSecret(
                  InsecureSecretKeyAccess::Get()),
              Eq("secret"));

  absl::string_view secret = serialization->SerializedKeyProto().GetSecret(
      InsecureSecretKeyAccess::Get());
  EXPECT_THAT(secret, Eq("secret"));
}

TEST_F(ProtoKeySerializationTest, DynamicCastAndTypeIndex) {
  RestrictedData serialized_key =
      RestrictedData("serialized_key", InsecureSecretKeyAccess::Get());
  absl::StatusOr<ProtoKeySerialization> serialization =
      ProtoKeySerialization::Create("type_url", serialized_key,
                                    KeyMaterialTypeTP::kSymmetric,
                                    OutputPrefixTypeTP::kTink,
                                    /*id_requirement=*/12345);
  ASSERT_THAT(serialization.status(), IsOk());

  const Serialization* base = &*serialization;
  EXPECT_THAT(GetTypeIndex(*base),
              Eq(GetStaticTypeIndex<ProtoKeySerialization>()));
  EXPECT_THAT(DynamicCast<const Serialization*>(base), Eq(&*serialization));
  EXPECT_THAT(DynamicCast<const ProtoKeySerialization*>(base),
              Eq(&*serialization));
  EXPECT_THAT(DynamicCast<const NoIdSerialization*>(base), IsNull());
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
