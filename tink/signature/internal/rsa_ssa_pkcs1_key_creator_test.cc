// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

#include "tink/signature/internal/rsa_ssa_pkcs1_key_creator.h"

#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "absl/types/optional.h"
#include "tink/internal/fips_utils.h"
#include "tink/internal/key_gen_configuration_impl.h"
#include "tink/internal/testing/scoped_fips_restriction.h"
#include "tink/key_gen_configuration.h"
#include "tink/key_status.h"
#include "tink/keyset_handle.h"
#include "tink/signature/rsa_ssa_pkcs1_parameters.h"
#include "tink/signature/rsa_ssa_pkcs1_private_key.h"
#include "tink/signature/rsa_ssa_pkcs1_proto_serialization.h"
#include "tink/util/test_matchers.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::testing::Eq;
using ::testing::IsTrue;
using ::testing::Not;
using ::testing::SizeIs;
using ::testing::TestWithParam;
using ::testing::Values;

struct TestCase {
  absl::optional<int> id_requirement;
  std::string output_prefix;
};

using KeyCreatorsTest = TestWithParam<TestCase>;

INSTANTIATE_TEST_SUITE_P(
    KeyCreatorsTestSuite, KeyCreatorsTest,
    Values(TestCase{0x02030400, std::string("\x01\x02\x03\x04\x00", 5)},
           TestCase{std::nullopt, ""}));

TEST_P(KeyCreatorsTest, CreateRsaSsaPkcs1PrivateKeyWorks) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  TestCase test_case = GetParam();

  RsaSsaPkcs1Parameters::Variant variant =
      test_case.id_requirement.has_value()
          ? RsaSsaPkcs1Parameters::Variant::kTink
          : RsaSsaPkcs1Parameters::Variant::kNoPrefix;
  absl::StatusOr<RsaSsaPkcs1Parameters> parameters =
      RsaSsaPkcs1Parameters::Builder()
          .SetModulusSizeInBits(3072)
          .SetHashType(RsaSsaPkcs1Parameters::HashType::kSha256)
          .SetVariant(variant)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<RsaSsaPkcs1PrivateKey>> private_key =
      CreateRsaSsaPkcs1Key(*parameters, test_case.id_requirement);
  ASSERT_THAT(private_key, IsOk());

  EXPECT_THAT((*private_key)->GetOutputPrefix(), Eq(test_case.output_prefix));
  EXPECT_THAT((*private_key)->GetIdRequirement(), Eq(test_case.id_requirement));
}

TEST_P(KeyCreatorsTest, CreateRsaSsaPkcs1PrivateKeyTwiceYieldsDifferentKeys) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  TestCase test_case = GetParam();

  RsaSsaPkcs1Parameters::Variant variant =
      test_case.id_requirement.has_value()
          ? RsaSsaPkcs1Parameters::Variant::kTink
          : RsaSsaPkcs1Parameters::Variant::kNoPrefix;
  absl::StatusOr<RsaSsaPkcs1Parameters> parameters =
      RsaSsaPkcs1Parameters::Builder()
          .SetModulusSizeInBits(3072)
          .SetHashType(RsaSsaPkcs1Parameters::HashType::kSha256)
          .SetVariant(variant)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<RsaSsaPkcs1PrivateKey>> private_key1 =
      CreateRsaSsaPkcs1Key(*parameters, test_case.id_requirement);
  ASSERT_THAT(private_key1, IsOk());

  absl::StatusOr<std::unique_ptr<RsaSsaPkcs1PrivateKey>> private_key2 =
      CreateRsaSsaPkcs1Key(*parameters, test_case.id_requirement);
  ASSERT_THAT(private_key2, IsOk());

  EXPECT_THAT(**private_key1, Not(Eq(**private_key2)));
}

TEST_P(KeyCreatorsTest, CreateKeysetHandleFromConfigWithRsaSsaPkcs1KeyWorks) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  ASSERT_THAT(RegisterRsaSsaPkcs1ProtoSerialization(), IsOk());
  TestCase test_case = GetParam();

  RsaSsaPkcs1Parameters::Variant variant =
      test_case.id_requirement.has_value()
          ? RsaSsaPkcs1Parameters::Variant::kTink
          : RsaSsaPkcs1Parameters::Variant::kNoPrefix;
  absl::StatusOr<RsaSsaPkcs1Parameters> parameters =
      RsaSsaPkcs1Parameters::Builder()
          .SetModulusSizeInBits(3072)
          .SetHashType(RsaSsaPkcs1Parameters::HashType::kSha256)
          .SetVariant(variant)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  KeyGenConfiguration key_creator_config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<RsaSsaPkcs1Parameters>(
          CreateRsaSsaPkcs1Key, key_creator_config),
      IsOk());

  KeysetHandleBuilder::Entry entry =
      KeysetHandleBuilder::Entry::CreateFromCopyableParams(
          *parameters, KeyStatus::kEnabled, /*is_primary=*/true,
          /*id=*/123);
  absl::StatusOr<KeysetHandle> handle = KeysetHandleBuilder()
                                            .AddEntry(std::move(entry))
                                            .Build(key_creator_config);
  ASSERT_THAT(handle.status(), IsOk());

  EXPECT_THAT(*handle, SizeIs(1));
  EXPECT_THAT((*handle)[0].GetStatus(), Eq(KeyStatus::kEnabled));
  EXPECT_THAT((*handle)[0].GetId(), Eq(123));
  EXPECT_THAT((*handle)[0].IsPrimary(), IsTrue());
  EXPECT_THAT((*handle)[0].GetKey()->GetParameters(), Eq(*parameters));
}

TEST(RsaSsaPkcs1KeyCreatorTest,
     CreateRsaSsaPkcs1KeySucceedsInFipsModeWithBoringCrypto) {
  if (!IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Requires BoringCrypto.";
  }
  ScopedFipsRestriction fips_restriction;
  absl::StatusOr<RsaSsaPkcs1Parameters> parameters =
      RsaSsaPkcs1Parameters::Builder()
          .SetModulusSizeInBits(2048)
          .SetHashType(RsaSsaPkcs1Parameters::HashType::kSha256)
          .SetVariant(RsaSsaPkcs1Parameters::Variant::kNoPrefix)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(
      CreateRsaSsaPkcs1Key(*parameters, /*id_requirement=*/std::nullopt),
      IsOk());
}

TEST(RsaSsaPkcs1KeyCreatorTest,
     CreateRsaSsaPkcs1KeyFailsInFipsModeWithoutBoringCrypto) {
  if (IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Only applies when BoringCrypto is not enabled.";
  }
  ScopedFipsRestriction fips_restriction;
  absl::StatusOr<RsaSsaPkcs1Parameters> parameters =
      RsaSsaPkcs1Parameters::Builder()
          .SetModulusSizeInBits(2048)
          .SetHashType(RsaSsaPkcs1Parameters::HashType::kSha256)
          .SetVariant(RsaSsaPkcs1Parameters::Variant::kNoPrefix)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(
      CreateRsaSsaPkcs1Key(*parameters, /*id_requirement=*/std::nullopt),
      StatusIs(absl::StatusCode::kInternal));
}

TEST(RsaSsaPkcs1KeyCreatorTest, CreateRsaSsaPkcs1KeyMissingIdRequirementFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<RsaSsaPkcs1Parameters> parameters =
      RsaSsaPkcs1Parameters::Builder()
          .SetModulusSizeInBits(2048)
          .SetHashType(RsaSsaPkcs1Parameters::HashType::kSha256)
          .SetVariant(RsaSsaPkcs1Parameters::Variant::kTink)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(
      CreateRsaSsaPkcs1Key(*parameters, /*id_requirement=*/std::nullopt),
      StatusIs(absl::StatusCode::kInvalidArgument));
}

TEST(RsaSsaPkcs1KeyCreatorTest,
     CreateRsaSsaPkcs1KeyUnexpectedIdRequirementFails) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  absl::StatusOr<RsaSsaPkcs1Parameters> parameters =
      RsaSsaPkcs1Parameters::Builder()
          .SetModulusSizeInBits(2048)
          .SetHashType(RsaSsaPkcs1Parameters::HashType::kSha256)
          .SetVariant(RsaSsaPkcs1Parameters::Variant::kNoPrefix)
          .Build();
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateRsaSsaPkcs1Key(*parameters, /*id_requirement=*/123),
              StatusIs(absl::StatusCode::kInvalidArgument));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
