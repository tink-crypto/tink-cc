// Copyright 2024 Google LLC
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

#include "tink/signature/internal/slh_dsa_key_creator.h"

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
#include "tink/signature/internal/slh_dsa_proto_serialization.h"
#include "tink/signature/slh_dsa_parameters.h"
#include "tink/signature/slh_dsa_private_key.h"
#include "tink/util/test_matchers.h"

namespace crypto {
namespace tink {
namespace internal {
namespace {

using ::absl_testing::IsOk;
using ::absl_testing::StatusIs;
using ::testing::Eq;
using ::testing::IsTrue;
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

TEST_P(KeyCreatorsTest, CreateSlhDsaPrivateKeyWorks) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  TestCase test_case = GetParam();

  SlhDsaParameters::Variant variant =
      test_case.id_requirement.has_value()
          ? SlhDsaParameters::Variant::kTink
          : SlhDsaParameters::Variant::kNoPrefix;
  absl::StatusOr<SlhDsaParameters> parameters = SlhDsaParameters::Create(
      SlhDsaParameters::HashType::kSha2,
      /*private_key_size_in_bytes=*/64,
      SlhDsaParameters::SignatureType::kSmallSignature, variant);
  ASSERT_THAT(parameters, IsOk());

  absl::StatusOr<std::unique_ptr<SlhDsaPrivateKey>> private_key =
      CreateSlhDsaKey(*parameters, test_case.id_requirement);
  ASSERT_THAT(private_key, IsOk());

  EXPECT_THAT((*private_key)->GetOutputPrefix(), Eq(test_case.output_prefix));
  EXPECT_THAT((*private_key)->GetIdRequirement(), Eq(test_case.id_requirement));
}

TEST_P(KeyCreatorsTest, CreateKeysetHandleFromConfigWithSlhDsaKeyWorks) {
  if (IsFipsModeEnabled() && !IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Not supported in FIPS-only mode without BoringCrypto.";
  }
  ASSERT_THAT(RegisterSlhDsaProtoSerialization(), IsOk());
  TestCase test_case = GetParam();

  SlhDsaParameters::Variant variant =
      test_case.id_requirement.has_value()
          ? SlhDsaParameters::Variant::kTink
          : SlhDsaParameters::Variant::kNoPrefix;
  absl::StatusOr<SlhDsaParameters> parameters = SlhDsaParameters::Create(
      SlhDsaParameters::HashType::kSha2,
      /*private_key_size_in_bytes=*/64,
      SlhDsaParameters::SignatureType::kSmallSignature, variant);
  ASSERT_THAT(parameters, IsOk());

  KeyGenConfiguration key_creator_config;
  ASSERT_THAT(
      internal::KeyGenConfigurationImpl::AddKeyCreator<SlhDsaParameters>(
          CreateSlhDsaKey, key_creator_config),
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

TEST(SlhDsaKeyCreatorTest, CreateShake256fKeyWorksOutsideFipsMode) {
  if (IsFipsModeEnabled()) {
    GTEST_SKIP() << "Not supported in FIPS mode";
  }
  absl::StatusOr<SlhDsaParameters> parameters =
      SlhDsaParameters::Create(SlhDsaParameters::HashType::kShake,
                               /*private_key_size_in_bytes=*/128,
                               SlhDsaParameters::SignatureType::kFastSigning,
                               SlhDsaParameters::Variant::kNoPrefix);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateSlhDsaKey(*parameters, /*id_requirement=*/std::nullopt),
              IsOk());
}

TEST(SlhDsaKeyCreatorTest, CreateShake256fKeyFailsInFipsMode) {
  ScopedFipsRestriction fips_restriction;
  absl::StatusOr<SlhDsaParameters> parameters =
      SlhDsaParameters::Create(SlhDsaParameters::HashType::kShake,
                               /*private_key_size_in_bytes=*/128,
                               SlhDsaParameters::SignatureType::kFastSigning,
                               SlhDsaParameters::Variant::kNoPrefix);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateSlhDsaKey(*parameters, /*id_requirement=*/std::nullopt),
              StatusIs(absl::StatusCode::kInternal));
}

TEST(SlhDsaKeyCreatorTest,
     CreateSha2128sKeySucceedsInFipsModeWithBoringCrypto) {
  if (!IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Requires BoringCrypto.";
  }
  ScopedFipsRestriction fips_restriction;
  absl::StatusOr<SlhDsaParameters> parameters =
      SlhDsaParameters::Create(SlhDsaParameters::HashType::kSha2,
                               /*private_key_size_in_bytes=*/64,
                               SlhDsaParameters::SignatureType::kSmallSignature,
                               SlhDsaParameters::Variant::kNoPrefix);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateSlhDsaKey(*parameters, /*id_requirement=*/std::nullopt),
              IsOk());
}

TEST(SlhDsaKeyCreatorTest,
     CreateSha2128sKeyFailsInFipsModeWithoutBoringCrypto) {
  if (IsFipsEnabledInSsl()) {
    GTEST_SKIP() << "Only applies when BoringCrypto is not enabled.";
  }
  ScopedFipsRestriction fips_restriction;
  absl::StatusOr<SlhDsaParameters> parameters =
      SlhDsaParameters::Create(SlhDsaParameters::HashType::kSha2,
                               /*private_key_size_in_bytes=*/64,
                               SlhDsaParameters::SignatureType::kSmallSignature,
                               SlhDsaParameters::Variant::kNoPrefix);
  ASSERT_THAT(parameters, IsOk());

  EXPECT_THAT(CreateSlhDsaKey(*parameters, /*id_requirement=*/std::nullopt),
              StatusIs(absl::StatusCode::kInternal));
}

}  // namespace
}  // namespace internal
}  // namespace tink
}  // namespace crypto
